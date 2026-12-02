# ==============================================================================
# [파일 설명]
# 업무 흐름 계층 — Router와 Repository 사이에서 처리 순서·상태 전이·트랜잭션
# 경계를 소유한다(3층 분리: Router → Workflow → Repository). (Issue #116)
#
#   - commit은 여기서만 한다. Repository는 commit하지 않는다.
#   - **AI 후보 경로는** 4단계 가드레일을 실행 시점에 다시 부르지 않는다. 가드레일은
#     AI 제안 생성 직후 1회 수행되고 통과한 제안이 EXECUTABLE이 되므로, 여기서는 그
#     상태를 확인만 한다 (Issue #113 §2, packages/schemas/candidates.py). 단 저장된
#     행이 현행 후보 계약(typed parameters, #154)대로인지는 접수 시점에 재확인한다 —
#     가드레일 재실행이 아니라 저장소 무결성 확인이다.
#   - **원복 경로에는 그 1회가 없다.** 롤백 3종은 후보가 될 수 없어(ADR-0004 정책 ②)
#     제안 생성 시점 자체가 없으므로, 4단계를 실행 직전에 부르는 것이 유일한 자리다
#     (run_revert_size_execution → _run_rollback_guardrails). 두 경로가 다른 것은
#     **부르는 시점**이지 통과해야 하는 단계 수가 아니다 — 정책 ①은 롤백도 네 단계를
#     본편과 동일하게 전부 지날 것을 요구한다. (Issue #241)
#   - 접수(reserve_execution)와 실행(run_rightsizing_execution)은 갈라져 있다. 예약은
#     IN_PROGRESS 레코드를 남기는 데까지고, 그 예약을 실행으로 넘기는 디스패치는
#     dispatcher.py 몫이다. 후보 INVALIDATED 전이는 아직 붙지 않았다.
#   - 같은 대상(target_arn)에는 끝나지 않은 실행을 하나만 둔다(T-10 · #595). 관제자 접수는
#     409 TARGET_EXECUTION_IN_PROGRESS, 자동 격리는 건너뜀 사유로 거절한다. 판정과 INSERT 사이의
#     경합은 대상 단위 advisory lock 이 막는다(_refuse_if_target_busy). 진행 중인 실행 자신의
#     원복(자동 원복 · 원본이 ROLLBACK_INITIATED 인 관제자 복구)은 같은 실행의 연장이라 막지 않는다.
#   - 승인을 기다리는 동안 근거가 사라진 FinOps 실행은 시작하지 않는다(T-10 · #595). 대상 자산이
#     사라졌거나 최신 판정이 더는 후보가 아니면 첫 AWS 호출 전에 FAILED(변경 없이 실패)로 닫고
#     (refuse_start_if_target_changed), 다운사이징은 실행 직전 백업이 잡은 타입이 탐지 당시 타입과
#     다르면 멈춘다(run_rightsizing_execution). 확인할 근거가 없으면 막지 않는다. 바뀐 것을 확인했을
#     때만 멈춘다.
#   - 실행(run_rightsizing_execution)은 단계 기록까지만 커밋하고 **종료 상태는
#     확정하지 않는다.** 확정은 close_execution 하나가 하며, 실행 종료와 Incident
#     전이를 한 트랜잭션에 넣는다 — 실행만 먼저 옮기면 ACTION_IN_PROGRESS인데
#     진행 중 실행이 없는 조합이 생겨 상세 조회가 500이 된다(api/incidents.py
#     응답 계약). 그 둘을 언제 부를지 고르는 것은 dispatcher.py다. (Issue #232)
#   - 조치 직전 스펙 JSON 백업은 여기서 커밋한다(store_instance_spec_backup).
#     캡처는 services/aws/backup.py가, 저장·결속·커밋 순서는 이 계층이 소유한다 —
#     "AWS 변경보다 먼저 커밋"이 트랜잭션 경계의 문제이기 때문이다.
#   - 접수 경로는 둘이다. 본편 7종은 Guardrail PASS 후보(EXECUTABLE)에서, 롤백
#     3종은 복구를 열어 준 원본 실행에서 접수한다 — 롤백은 후보가 될 수 없다
#     (ADR-0004 정책 ②, packages/schemas/candidates.py). (Issue #126)
#   - AI 분석 결과와 보호 자산의 서버 격리 제안(record_agent_analysis · offer_protected_isolation),
#     차단이 SUCCESS로 끝난 뒤의 해제 제안(offer_nacl_release)이 후보를 만든다. 서버 제안도 가드레일
#     4단계는 똑같이 1회 지나며, 모델의 분석 결과와 구분한다. (Issue #329 · #598)
#     서버 격리 제안은 만들 때 가리키는 근거 사본으로 추천 판정을 한 번 남긴다 — 실행 권한과 무관하다.
#   - 사람 승인 없는 자동 격리(High 선차단·Medium 타임아웃)의 접수는
#     reserve_auto_isolation이다. 호출부가 먼저 돌린 가드레일 판정(PASS·FAIL)을 실행과
#     함께 저장하며 AWS를 부르지 않는다. (Issue #447)
#   - 관제자 실행 접수 · 종료는 요청자의 테넌트 범위(tenancy.TenantScope)로 판정한다. 판정 순서는
#     범위(404) → 같은 Key 재요청(실행만) → 대상 인시던트 테넌트의 정지(409) → 인시던트 · 제안
#     상태(409)다(packages/schemas/api/tenants.py 머리말).
#   - HTTP 요청은 actor(auth.admin_service.Actor)를 넘긴다. 이 계층이 쓰기 트랜잭션 첫머리에서 users 잠금을
#     잡고 세션 · 기능 권한(실행 EXECUTE_ACTION · 종료 RESOLVE_INCIDENT, #572 5번) · 담당 고객을 다시 판정해
#     (_live_actor) 그 시점의 범위로 위 판정을 한다 — 의존성이 본 신원은 스냅샷이라, 그 뒤 회수된 담당 · 등급 ·
#     부여 권한 · 세션으로는 쓰지 못한다. actor 없는 호출은 서버 내부의 신뢰
#     경로이며 명시 범위(scope, 기본 전부)를 받는다. 이미 접수 · 진행 중인 실행은 이후의 담당 변경으로 취소되지
#     않는다(디스패처는 범위를 다시 보지 않는다).
#   - 감사 기록(T-2 · #544)의 사람 행위자는 HTTP 에서는 위의 재판정 신원이다. 신뢰 경로는 기록할 사람을
#     audit_actor 로 직접 밝히며, 그 값은 범위 · 정지 판정에 쓰이지 않는다(_write_context).
#   - AWS 자격(#533 E)은 요청자가 아니라 기록의 소유 테넌트다(tenant_access_for). 실행 · 판정은 dispatcher 가
#     실행 행의 소유로 문맥을 세운 채 부르고, 가드레일 ④ 를 부르는 자리(AI 후보 · 해제 제안 · 원복)는 여기서
#     직접 세운다. 소속 없는 기록(NULL)은 「테넌트 없음」 문맥이다 — 소유를 추론하지 않는다.
#   - 플랫폼 활동 로그(#589)는 새로 일어난 사실만 남긴다 — 승인 · 종료 · 분석 · 자동 발동 · 확정 · 가드레일 거절은
#     그 변경과 같은 트랜잭션에서 commit 직전에, 관제자 접수의 정지 테넌트 거절(409)만 요청을 되돌린 뒤 따로 남긴다.
#     같은 Key 재생 · 경합 패배 · 이미 종료 · 건너뜀 · 판정 보류 재시도는 남기지 않는다. 사람 행위자는 HTTP 의
#     재판정 신원(등급 · 세션 포함)뿐이다 — actor 없는 신뢰 경로는 그 값을 모르므로 사람 행을 남기지 않는다.
# ==============================================================================

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum, unique
from ipaddress import IPv4Address

import notification_events
import platform_event_log
from ai import guardrails
from ai.capabilities import secops_action_targets
from auth import access as auth_access
from auth import permissions as auth_permissions
from auth import service as auth_service
from auth.admin_service import Actor
from config import get_settings
from db import mappers, models
from db.repositories import assets as assets_repo
from db.repositories import audit as audit_repo
from db.repositories import auth as auth_repo
from db.repositories import executions as executions_repo
from db.repositories import guardrails as guardrails_repo
from db.repositories import incidents as incidents_repo
from db.repositories import notification_events as notification_events_repo
from db.repositories import platform_events as platform_events_repo
from db.repositories import tenants as tenants_repo
from exceptions import ApiError, OutOfScopeError
from identifiers import canonical_id
from incident_analysis import analysis_result_from
from isolation_timing import current_trace
from logging_config import log_context
from pydantic import ValidationError
from schemas.agents import AgentGraphOutput
from schemas.api.actions import (
    ExecuteActionRequest,
    ExecuteActionResponse,
    ExecutionStatus,
)
from schemas.api.assets import AssetType, RelationType
from schemas.api.audit import AuditActorKind
from schemas.api.auth import FeaturePermission
from schemas.api.errors import ErrorCode
from schemas.api.incidents import (
    GuardDutyRecommendationEvidence,
    IncidentCategory,
    IncidentStatus,
    ResolutionJudgement,
    ResponseMode,
    RiskLevel,
)
from schemas.api.tenants import TenantStatus
from schemas.asset_roles import ROLE_ISOLATION, ROLE_TAG_KEY
from schemas.autoscaling import AutoscalingExecutionPlan
from schemas.backups import (
    InstanceSpecBackup,
    NaclRuleIndexBackup,
    ScaleInProtectionBackup,
    ScaleInProtectionResult,
)
from schemas.candidates import CandidateStatus, RunbookCandidateData
from schemas.executions import (
    ASSET_MAY_HAVE_CHANGED_EFFECTS,
    EXECUTION_NON_TERMINAL_STATUSES,
    EXECUTION_RECOVERABLE_STATUSES,
    EXECUTION_SETTLED_STATUSES,
    EXECUTION_TERMINAL_STATUSES,
    ExecutionEffect,
    ExecutionStepResult,
    ExecutionStepStatus,
)
from schemas.guardrails import (
    GuardrailDecision,
    GuardrailStep,
    GuardrailValidationContext,
    GuardrailValidationRequest,
    GuardrailValidationResult,
)
from schemas.events import ThreatEventType
from schemas.evidence import EvidenceType, ThreatEvidence
from schemas.incidents import (
    AGENT_TERMINAL_STATUSES,
    INCIDENT_RESOLVABLE_STATUSES,
    AgentInvocationStatus,
    AgentWaitSchedule,
)
from schemas.intake import INCIDENT_TRIGGERING_VERDICTS
from schemas.platform_events import PlatformEventAction, PlatformEventOutcome
from schemas.precheck import (
    PrecheckOutcome,
    PrecheckReasonCode,
    VerificationMethod,
    build_verification_summary,
)
from schemas.runbook_parameters import (
    Ec2EnableAutoscalingParameters,
    Ec2IsolateParameters,
    NaclAddDenyParameters,
    NaclRestoreParameters,
    build_precheck_parameters,
)
from schemas.runbooks import (
    ROLLBACK_RUNBOOK_BY_MAIN_ID,
    ROLLBACK_RUNBOOK_IDS,
    RunbookId,
    TriggerSource,
)
from schemas.recommendations import IsolationRecommendationBasis
from schemas.savings import AISavingsEstimate
from security import isolation_recommendation
from services import rule_engine
from services.aws import backup, executor, rollback
from services.aws.client import TenantAccess, tenant_scope
from services.aws.errors import is_retryable, watch_dry_run_protocol
from services.aws.executor import parse_arn
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from tenancy import ALL_TENANTS, TenantScope

logger = logging.getLogger("vigilantis.workflow")


def _candidate_meets_contract(candidate: models.RunbookCandidate) -> bool:
    """저장된 후보가 현행 후보 계약(#154 typed parameters)에 맞는가.

    후보의 정상 경로는 계약(RunbookCandidateData) 검증을 거쳐 저장되지만, DB에는
    그 경로를 우회한 행이 있을 수 있다 — typed 계약 이전에 저장된 행과 마이그레이션
    backfill(빈 parameters)이 그렇다. EXECUTABLE 상태만 믿으면 ① Schema Check가
    세운 계약이 실행 접수에서 무너진다.

    접수만 막고 상세의 recommendations 노출은 거르지 않는다 — 응답 계약이
    AWAITING_APPROVAL에 제안 1개 이상을 요구해(api/incidents.py) 노출 필터는 그
    자리를 500으로 만든다. 이런 행의 실행 시도는 여기서 409로 떨어지는데, 그것은
    후보 선점 경합과 같은 코드라 FE가 이미 처리하는 경로다.
    """
    try:
        mappers.to_candidate_data(candidate)
    except ValidationError:
        logger.warning(
            "candidate_contract_invalid",
            extra={
                "candidate_id": candidate.candidate_id,
                "runbook_id": candidate.runbook_id.value,
            },
        )
        return False
    return True


@dataclass(frozen=True)
class ExecutionReservation:
    """created=True면 새 예약(202 Accepted), False면 같은 Key 재요청(200 OK)."""

    response: ExecuteActionResponse
    created: bool


def _to_response(row: models.ActionExecution) -> ExecuteActionResponse:
    return ExecuteActionResponse.model_validate(
        {
            "execution_id": row.execution_id,
            "status": row.status,
            "updated_at": row.updated_at,
        }
    )


def _replay_or_conflict(
    existing: models.ActionExecution, request: ExecuteActionRequest
) -> ExecutionReservation:
    """같은 Key가 같은 조치를 가리킬 때만 재요청이다 — 다른 조치면 409."""
    if (
        existing.incident_id != canonical_id(request.incident_id)
        or existing.runbook_id != request.runbook_id
    ):
        raise ApiError(ErrorCode.IDEMPOTENCY_KEY_CONFLICT)
    return ExecutionReservation(response=_to_response(existing), created=False)


def _live_actor(
    db: Session, actor: Actor, feature: FeaturePermission
) -> auth_service.CurrentUser:
    """HTTP 행위자를 쓰기 트랜잭션 첫머리에서 다시 판정한다 — users 잠금 → 캐시 비움 → 세션(무효 401) ·
    기능 권한(403, 라우트 의존성과 같은 auth.permissions 판정) 재판정. 담당 고객 · OPERATOR 부여 권한은 판정 때
    새로 읽는다(auth.service.resolve_current_user).

    잠금은 이 트랜잭션이 끝날 때까지 유지되고, 관리 쓰기(담당 배정 · 등급 · 역할 · 상태 · 세션 폐기)도 같은 잠금을
    잡는다 — 판정과 commit 사이에 회수가 끼어들지 않는다. 인시던트 · 테넌트 행 잠금보다 먼저 잡아 관리 쓰기(정지
    등)의 users → 테넌트 순서와 같게 둔다. 이 트랜잭션 안에서 AWS 를 부르지 않는다.
    """
    auth_repo.lock_users_table(db)
    db.expire_all()
    user = auth_service.resolve_current_user(
        db, actor.token, now=actor.clock(), idle_seconds=actor.idle_seconds, touch=False
    )
    auth_permissions.check_permission(user, feature)
    return user


@dataclass(frozen=True)
class _WriteContext:
    """관제자 쓰기(실행 접수 · 종료)의 판정 근거 — 범위 · 고객사 행위자 여부 · 감사 기록 행위자.

    event_actor 는 플랫폼 활동 로그(#589)의 사람 행위자다. HTTP 재판정 신원에서만 있다 — 신뢰 경로의
    audit_actor 에는 등급 · 세션이 없어 만들지 않는다(그 경로는 사람 행을 남기지 않는다).
    """

    scope: TenantScope
    customer: bool
    audit_actor: audit_repo.Actor
    event_actor: platform_events_repo.EventActor | None = None


def _write_context(
    db: Session,
    *,
    scope: TenantScope,
    actor: Actor | None,
    audit_actor: audit_repo.Actor | None,
    feature: FeaturePermission,
) -> _WriteContext:
    """인시던트 · 테넌트를 잠그기 전에 한 번 정한다.

    actor(HTTP 자격)를 주면 범위 · 고객사 여부 · 기록 행위자를 모두 users 잠금 안에서 재판정한 같은 사용자에서
    얻는다(_live_actor — feature 는 이 쓰기에 필요한 기능 권한이다). 그래서 명시 범위나 audit_actor 를 함께 받지 않는다. actor 가 없으면 서버 내부의 신뢰
    호출이라 받은 scope 를 쓰고 고객사 행위자가 아니며, 기록할 사람(audit_actor, SYSTEM 아님)을 직접 밝혀야
    한다 — audit_actor 는 기록에만 쓰고 범위 · 정지 판정에 쓰지 않는다. 인자 오류는 DB 를 읽기 전에 거절한다.
    """
    if actor is None:
        if not isinstance(audit_actor, audit_repo.Actor):
            raise TypeError("actor 없는 호출은 기록할 사람(audit_actor)을 밝혀야 합니다")
        if audit_actor.kind is AuditActorKind.SYSTEM:
            raise ValueError("관제자 승인 · 종료의 기록 행위자는 사람이어야 합니다")
        return _WriteContext(scope=scope, customer=False, audit_actor=audit_actor)
    if audit_actor is not None:
        raise TypeError("actor 와 audit_actor 를 함께 줄 수 없습니다 — 행위자는 재판정 신원입니다")
    if scope.tenant_ids is not None:
        raise ValueError("actor 가 있으면 범위는 재판정 신원이 정합니다 — 명시 범위를 함께 줄 수 없습니다")
    if not isinstance(actor, Actor):
        raise TypeError("actor 는 HTTP 자격(auth.admin_service.Actor)이어야 합니다")
    user = _live_actor(db, actor, feature)
    return _WriteContext(
        scope=auth_access.tenant_scope_of(user),
        customer=not auth_access.is_platform_account(user),
        audit_actor=audit_repo.person(user.user_id, user.account_type),
        # 감사 행위자로 줄이기 전의 재판정 신원 — 등급 · 세션은 여기서만 남아 있다
        event_actor=platform_events_repo.person(user),
    )


def _check_scope(db: Session, incident_id: str, scope: TenantScope) -> None:
    """범위 밖 인시던트는 없는 것이다(404) — 같은 Key 재요청보다 먼저 본다.

    재요청보다 앞이라 범위 밖 인시던트의 Key 로 남의 실행 응답이 재생되지 않는다. 전체 범위는 읽지 않는다 —
    존재 확인은 뒤의 접수 근거 확인이 한다.
    """
    if scope.is_platform:
        return
    stored_id = canonical_id(incident_id)
    incident = incidents_repo.get_incident(db, stored_id) if stored_id else None
    if incident is None:
        raise ApiError(ErrorCode.INCIDENT_NOT_FOUND)
    if not scope.covers(incident.tenant_id):
        # 있는데 범위 밖 — 응답은 같은 404 이고 활동 로그에만 남는다(#589 B · ACCESS_OUT_OF_SCOPE)
        raise OutOfScopeError(ErrorCode.INCIDENT_NOT_FOUND)


def _tenant_suspended(db: Session, tenant_id: str | None) -> bool:
    """대상 인시던트의 테넌트가 정지됐는가 — 요청자 소속이 아니라 기록의 소속으로 본다(ADR-0012 §3).

    FOR SHARE 로 읽어 commit 까지 정지 전이를 막는다 — 정지가 commit 된 뒤에 접수 · 종료되는 일이 없다.
    소속 없는 MVP 기록은 정지될 테넌트가 없다.
    """
    if tenant_id is None:
        return False
    tenant = tenants_repo.read_tenant_for_share(db, tenant_id)
    return tenant is not None and tenant.status is TenantStatus.SUSPENDED


def tenant_access_for(db: Session, tenant_id: str | None) -> TenantAccess | None:
    """기록에 저장된 소유 테넌트의 접근 재료 — 실행 · 판정 · 가드레일 ④ 가 이 자격으로 나간다(#533 E).

    요청자 소속이 아니라 실행 · 인시던트 행의 tenant_id 로 고른다(ADR-0012 §2). None(소속 없는 MVP
    기록)은 None 이다 — ARN · 계정으로 소유를 추론하지 않고, tenant_scope(None) 이 바깥 문맥을 가린다.
    상태는 보지 않는다 — 정지 관문은 따로 있고, 정지 뒤에도 종료 판정 · 자동 원복은 이 자격으로 끝까지
    돈다(ADR-0012 §3). 역할 ARN · ExternalId 는 수정 API 가 바꾸지 않는 칸이다. 잠그지 않고 commit 하지
    않는다 — 호출부 트랜잭션 안에서 읽는다. 자격(STS)은 여기서 받지 않는다 — 첫 AWS 서명 때 받는다.
    """
    if tenant_id is None:
        return None
    tenant = db.get(models.Tenant, tenant_id)
    return TenantAccess(tenant.tenant_id, tenant.access_role_arn, tenant.external_id)


def _arn_account(arn: str) -> str | None:
    parts = arn.split(":", 5)
    return parts[4] if len(parts) == 6 else None


def in_owner_account(owner: TenantAccess | None, arn: str) -> bool:
    """가드레일 ③ 의 계정 조건(ADR-0012 §2) — 대상 ARN 의 계정이 소유 테넌트의 계정인가.

    테넌트 A 의 기록으로 테넌트 B 의 자원을 부르지 않게 한다. 소유 테넌트의 계정은 역할 ARN 의 계정
    칸이다(DB CHECK role_in_tenant_account 가 aws_account_id 와 같음을 보장한다). 소유 없음(None)은
    조건이 없다 — 지금 그대로이며 계정으로 소유를 추론하지 않는다.
    """
    if owner is None:
        return True
    return _arn_account(arn) == _arn_account(owner.access_role_arn)


def _executable_candidate(
    db: Session, request: ExecuteActionRequest
) -> models.RunbookCandidate:
    """요청한 Runbook과 일치하는 EXECUTABLE 후보. 없으면 409로 거절한다."""
    incident_id = canonical_id(request.incident_id)
    incident = incidents_repo.lock_incident(db, incident_id) if incident_id else None
    if incident is None:
        raise ApiError(ErrorCode.INCIDENT_NOT_FOUND)
    # 정지는 상태보다 먼저다 — 새 실행은 고객 계정에 들어가는 일이라 플랫폼 운영자도 409다
    if _tenant_suspended(db, incident.tenant_id):
        raise ApiError(ErrorCode.TENANT_SUSPENDED)
    # 종료와 같은 부모→후보 잠금 순서다. 늦은 승인으로 종료된 사건을 재개하지 않는다.
    if incident.status is IncidentStatus.RESOLVED:
        raise ApiError(ErrorCode.PROPOSAL_NOT_EXECUTABLE)

    executable = incidents_repo.list_candidates(
        db, incident_id, status=CandidateStatus.EXECUTABLE
    )
    for candidate in sorted(executable, key=lambda row: row.created_at):
        if candidate.runbook_id == request.runbook_id:
            # 계약 위반 저장분은 실행할 수 없는 제안이다 — 상태가 EXECUTABLE이어도
            # 접수하지 않는다(_candidate_meets_contract 참조)
            if not _candidate_meets_contract(candidate):
                break
            return candidate
    raise ApiError(ErrorCode.PROPOSAL_NOT_EXECUTABLE)


def _recoverable_origin(
    db: Session, request: ExecuteActionRequest
) -> models.ActionExecution:
    """요청한 롤백을 열어 준 원본 실행. 없으면 409로 거절한다.

    "열어 준다"의 기준은 상세 응답의 available_recovery_runbook_ids와 같다 —
    짝(ROLLBACK_RUNBOOK_BY_MAIN_ID)이 맞고, 원본이 복구 가능 상태이며, 아직
    복구가 접수되지 않은 실행이다. 한 원본에 두 번째 복구는 오지 않는다.
    """
    incident_id = canonical_id(request.incident_id)
    incident = incidents_repo.get_incident(db, incident_id) if incident_id else None
    if incident is None:
        raise ApiError(ErrorCode.INCIDENT_NOT_FOUND)
    # 관제자 복구도 고객 계정에 새로 들어가는 실행이다. 정지 전에 시작된 실행의 자동 원복
    # (initiate_auto_rollback)은 이 경로를 지나지 않는다(ADR-0012 §3)
    if _tenant_suspended(db, incident.tenant_id):
        raise ApiError(ErrorCode.TENANT_SUSPENDED)

    requested = request.runbook_id.value
    for row in executions_repo.list_by_incident(db, incident_id):
        if ROLLBACK_RUNBOOK_BY_MAIN_ID.get(row.runbook_id.value) != requested:
            continue
        if row.status not in EXECUTION_RECOVERABLE_STATUSES:
            continue
        # 잠근 뒤 다시 확인한다 — 동시에 들어온 다른 복구 접수가 이미 자식을
        # 남겼거나 원본 상태를 옮겼을 수 있다. 잠금은 commit까지 유지된다.
        origin = executions_repo.lock_execution(db, row.execution_id)
        if origin is None or origin.status not in EXECUTION_RECOVERABLE_STATUSES:
            continue
        if executions_repo.list_rollback_children(db, origin.execution_id):
            continue
        return origin
    raise ApiError(ErrorCode.PROPOSAL_NOT_EXECUTABLE)


def _recovery_backup_record_id(
    db: Session, origin: models.ActionExecution
) -> str | None:
    """관제자 복구 접수가 자식에 결속할 백업 레코드 id — 원본 실행에서만 조회한다. (Issue #241)

    **요청은 원복 값의 출처를 나르지 않는다.** ExecuteActionRequest에 backup_record_id가
    없는 것이 계약이며(정책 ③, packages/schemas/api/actions.py), 서버가 원본 행에 결속된
    레코드를 찾아 자식에 박는다. 자동 발동(initiate_auto_rollback)이 하는 것과 같은 일을
    같은 근거로 한다 — 두 경로가 다른 출처를 쓰면 "원천이 하나"라는 정책이 접수 주체에
    따라 달라진다. 결속을 접수 시점에 하지 않으면 실행은 자기 행에서 출처를 찾지 못하고
    (run_revert_size_execution은 요청도 후보도 보지 않는다) 정상 접수된 원복이 실행
    단계에서 실패한다.

    **없다고 접수를 거절하지는 않는다.** 거절하려면 화면의 복구 목록도 같은 조건이어야
    하는데(routers/incidents._recovery_ids), 그 목록은 GET /api/v1/incidents/{id}의 공개
    계약이라 여기서 함께 바꿀 자리가 아니다. 실제로 롤백 3종의 원본은 모두 backup_action이
    있는 런북이므로, 결속이 비어 있는 원본은 운영 경로에서 나오지 않는다 — 그때의 실행
    실패("원복 근거 없음")는 오히려 사실대로다.

    남의 실행이 만든 레코드는 받지 않는다. 결속(bind_backup_record)이 실행 자신이 만든
    레코드만 걸도록 돼 있어도, 그 불변식을 읽는 쪽에서 한 번 더 확인해야 잘못된 결속이
    조용히 원복 값으로 쓰이지 않는다.
    """
    record = (
        executions_repo.get_backup_record(db, origin.backup_record_id)
        if origin.backup_record_id is not None
        else None
    )
    if record is None or record.execution_id != origin.execution_id:
        return None
    return record.backup_record_id


def _active_on_target(
    db: Session, target_arn: str, *, own_origin_id: str | None = None
) -> list[models.ActionExecution]:
    """같은 대상의 끝나지 않은 실행. 대상 잠금을 잡은 뒤 본다(T-10 · #595).

    잠금(executions_repo.lock_target)은 이 트랜잭션이 끝날 때까지 유지된다. 그 안에서 확인하고 실행
    행을 넣어야 동시에 들어온 다른 접수가 이 행을 보거나 이 트랜잭션이 끝나기를 기다린다. 잠금 순서는
    경로마다 다르다. 승인 · 자동 격리는 인시던트 → (테넌트) → 대상이고, 관제자 복구는 인시던트를 잠그지 않고
    읽은 뒤 테넌트 → 원본 실행 → 대상 → 인시던트다. 만료 해제 접수는 차단 실행 → 인시던트 → (테넌트) → 대상이다.
    HTTP 예약끼리는 app_users 잠금에서 먼저 줄을 선다(auth.py). 이 잠금을 거치지 않는 만료 접수도
    NACL_RESTORE 승인과 마찬가지로 인시던트를 먼저, 대상을 나중에 잠근다. 원본을 먼저 잠그는 관제자 복구는
    인스턴스 · 보안 그룹 대상에만 열리므로, 만료 접수와 같은 유효한 NACL target_arn을 다루지 않는다.

    own_origin_id 는 관제자 복구가 되돌릴 원본이다. 원본이 ROLLBACK_INITIATED 면 그 자신이 끝나지 않은
    실행으로 잡히는데, 복구는 그 실행을 끝내는 일이라 막지 않는다.
    """
    executions_repo.lock_target(db, target_arn)
    return [
        row
        for row in executions_repo.list_active_on_target(db, target_arn)
        if row.execution_id != own_origin_id
    ]


def _refuse_if_target_busy(
    db: Session, target_arn: str, *, own_origin_id: str | None = None
) -> None:
    """관제자 접수의 동시 실행 관문. 같은 대상에 끝나지 않은 실행이 있으면 409."""
    if _active_on_target(db, target_arn, own_origin_id=own_origin_id):
        logger.info(
            "execution_refused_target_busy",
            extra={"target_arn": target_arn[:512]},
        )
        raise ApiError(ErrorCode.TARGET_EXECUTION_IN_PROGRESS)


def _move_incident_to_in_progress(db: Session, incident_id: str) -> None:
    """접수한 실행이 진행 중인 동안 Incident는 반드시 ACTION_IN_PROGRESS다.

    상세 응답 계약(api/incidents.py)이 상태와 자식 목록의 정합을 강제하므로,
    전이를 빠뜨리면 접수 직후 조회가 500이 된다. 출발 상태를 AWAITING_APPROVAL로
    전제하지 않고 실제 상태를 잠근 뒤 옮긴다 — 종료 상태(RESOLVED·FAILED)에서
    오는 관제자 복구 접수도 정규 경로이기 때문이다. RESOLVED는 "더 진행할
    제안·실행 없음"이지 자산이 원복됐다는 뜻이 아니다 (ADR-0004, Issue #126).

    RESOLVED에서 나올 때는 종료 판단(resolution·resolved_at)을 함께 지운다. 그
    값은 "지금 이 인시던트가 종료된 이유"를 말하므로 재개되면 거짓이 되고, 남겨
    두면 DB 제약이 전이 자체를 거절한다. 지워진 판단은 복원되지 않는다 — 남는
    것은 복구 실행 레코드가 가리키는 "재개됐다"는 사실뿐이므로, 판단 이력 자체가
    필요해지면 별도 이력 모델이 맞다 (Issue #199).
    """
    incident = incidents_repo.lock_incident(db, incident_id)
    if incident is None:
        raise ApiError(ErrorCode.INCIDENT_NOT_FOUND)
    if incident.status is IncidentStatus.ACTION_IN_PROGRESS:
        # 상태는 그대로여도 상세 응답의 자식 목록이 바뀌었으므로 updated_at은 올린다
        incidents_repo.touch_incident(db, incident_id)
        return
    incidents_repo.update_incident_status(
        db,
        incident_id,
        expected=incident.status,
        next_status=IncidentStatus.ACTION_IN_PROGRESS,
        clear_resolution=incident.status is IncidentStatus.RESOLVED,
    )


def reserve_execution(
    db: Session,
    request: ExecuteActionRequest,
    *,
    scope: TenantScope = ALL_TENANTS,
    actor: Actor | None = None,
    audit_actor: audit_repo.Actor | None = None,
    session_factory: Callable[[], Session] | None = None,
) -> ExecutionReservation:
    """조치 실행 예약 — (행위자 재판정) → 범위 확인 → 멱등 확인 → Incident 확인 → 테넌트 정지
    → 접수 근거 확인 → 예약 → 상태 전이.

    새 실행 행을 남길 때만 같은 트랜잭션에 감사 기록을 남긴다(T-2 · #544) — 같은 Key 재요청(200 재생) ·
    거절 · 후보 선점 실패는 기록이 없다. 플랫폼 활동 로그(#589)도 HTTP(actor)에서 같은 자리에 ACTION_APPROVE
    를 남긴다(원복 접수 포함). 정지 테넌트 거절(409)은 같은 Key 재확인 뒤에도 거절이고 session_factory 가
    있을 때만 요청 트랜잭션을 되돌리고 따로 남기기로 ACTION_BLOCK 을 남긴다. session_factory 는 그 기록에만
    쓴다 — 없으면(HTTP 라우터 밖의 actor 호출) 그 거절은 기록 없이 예전 그대로 409 로 올라간다.

    멱등 확인이 범위 다음 맨 앞이어야 한다. 재요청 시점에는 후보가 이미 CLAIMED라, 제안
    확인을 먼저 하면 정상 재요청이 200이 아니라 409로 떨어진다. 정지보다도 앞이라 정지 전에
    접수된 실행의 재요청은 200 재생이다.

    접수 근거는 Runbook 종류가 가른다 — 본편 7종은 EXECUTABLE 후보, 롤백 3종은
    복구를 열어 준 원본 실행이다.

    행위자 인자는 _write_context 가 정한다 — HTTP 는 actor(자격) 하나로 users 잠금 안에서 다시 판정한 그
    시점의 범위 · 기록 행위자를 쓰고, actor 없는 서버 내부 호출은 신뢰된 명시 범위(scope)와 audit_actor 를 준다.
    """
    context = _write_context(
        db,
        scope=scope,
        actor=actor,
        audit_actor=audit_actor,
        feature=FeaturePermission.EXECUTE_ACTION,
    )
    _check_scope(db, request.incident_id, context.scope)
    existing = executions_repo.get_by_idempotency_key(db, request.idempotency_key)
    if existing is not None:
        return _replay_or_conflict(existing, request)

    is_rollback = request.runbook_id.value in ROLLBACK_RUNBOOK_IDS
    try:
        source = (
            _recoverable_origin(db, request)
            if is_rollback
            else _executable_candidate(db, request)
        )
        # 되돌릴 값의 출처는 **접수 시점에** 정한다. 실행은 자기 행에 결속된 것만 읽으므로
        # (run_revert_size_execution) 여기서 박아 두지 않으면 원복이 근거를 찾지 못한다.
        backup_record_id = (
            _recovery_backup_record_id(db, source) if is_rollback else None
        )
        # 같은 대상의 동시 실행은 접수 근거 확인 뒤, INSERT 전에 막는다(T-10 · #595). 근거 확인보다
        # 앞이면 이미 끝난 제안의 재요청이 409 PROPOSAL_NOT_EXECUTABLE 대신 이 코드로 떨어진다
        _refuse_if_target_busy(
            db,
            source.target_arn,
            own_origin_id=source.execution_id if is_rollback else None,
        )
    except ApiError as exc:
        if exc.code in (
            ErrorCode.PROPOSAL_NOT_EXECUTABLE,
            ErrorCode.TENANT_SUSPENDED,
            ErrorCode.TARGET_EXECUTION_IN_PROGRESS,
        ):
            # 최초 멱등 조회와 접수 근거 확인 사이에 같은 Key의 앞선 요청이
            # commit되면 후보는 이미 CLAIMED고 롤백은 원본에 자식이 붙어 있다. 그 뒤에
            # 테넌트가 정지됐을 수도 있다(정지는 앞선 접수의 commit을 기다린다). 앞선 요청이 만든
            # 실행이 같은 대상을 차지해 동시 실행 관문에 걸릴 수도 있다. 어느 쪽이든
            # 같은 Key 재요청을 409로 오판하지 않도록 키를 한 번 더 확인한다.
            # 이 재확인은 INSERT 이전에만 둔다(이후에는 같은 세션의 자기 미커밋
            # 행이 잡혀 커밋 안 된 실행을 재생하게 된다).
            raced = executions_repo.get_by_idempotency_key(db, request.idempotency_key)
            if raced is not None:
                return _replay_or_conflict(raced, request)
            if (
                exc.code is ErrorCode.TENANT_SUSPENDED
                and context.event_actor is not None
                and session_factory is not None
            ):
                _record_suspended_block(
                    db, session_factory, canonical_id(request.incident_id), context.event_actor
                )
        raise

    try:
        # 실행 INSERT가 후보 선점보다 먼저다 — 동시 요청의 관문은 idempotency_key
        # 유니크 제약이어야 한다. 선점을 먼저 하면 뒤엣것이 409 PROPOSAL_NOT_EXECUTABLE로
        # 떨어져 같은 Key 재요청이 200을 받지 못한다.
        # SAVEPOINT로 감싸는 이유: 제약 위반이 바깥 트랜잭션까지 되돌리면 재조회를
        # 이어서 할 수 없다.
        with db.begin_nested():
            execution = executions_repo.create_execution(
                db,
                incident_id=source.incident_id,
                runbook_id=request.runbook_id,
                target_arn=source.target_arn,
                trigger_source=TriggerSource.USER_APPROVAL,
                candidate_id=None if is_rollback else source.candidate_id,
                parent_execution_id=source.execution_id if is_rollback else None,
                # 자동 발동과 같은 자리에 같은 값을 박는다(ADR-0008 §4 보강) — 원천이
                # 하나라는 정책은 어느 레코드에서 왔는지가 자식 행에 남을 때만 검증된다
                backup_record_id=backup_record_id,
                idempotency_key=request.idempotency_key,
            )
    except IntegrityError:
        # 같은 Key의 동시 요청 — 앞선 요청이 이미 예약했다
        # (db/repositories/executions.py 헤더 규정)
        raced = executions_repo.get_by_idempotency_key(db, request.idempotency_key)
        if raced is None:
            raise  # 멱등 키가 아닌 다른 제약 위반이다 — 500으로 보고한다
        return _replay_or_conflict(raced, request)
    audit_repo.record_execution_started(db, execution, context.audit_actor)

    if not is_rollback:
        claimed = incidents_repo.update_candidate_status(
            db,
            source.candidate_id,
            expected=CandidateStatus.EXECUTABLE,
            next_status=CandidateStatus.CLAIMED,
        )
        if not claimed:
            # 조회 이후 다른 요청이 후보를 선점했다. commit하지 않으므로 예약도 남지 않는다
            raise ApiError(ErrorCode.PROPOSAL_NOT_EXECUTABLE)

    _move_incident_to_in_progress(db, source.incident_id)
    if context.event_actor is not None:
        platform_events_repo.record_platform_event(
            db,
            PlatformEventAction.ACTION_APPROVE,
            context.event_actor,
            tenant_id=execution.tenant_id,
            target_id=execution.execution_id,
        )

    reserved = _to_response(execution)
    db.commit()
    return ExecutionReservation(response=reserved, created=True)


def _record_suspended_block(
    db: Session,
    session_factory: Callable[[], Session],
    incident_id: str,
    actor: platform_events_repo.EventActor,
) -> None:
    """관제자 접수의 정지 테넌트 거절(409)을 요청 트랜잭션 밖에 남긴다 — 요청은 아무것도 쓰지 않고 끝난다.

    테넌트는 rollback 전에 기록의 소속으로 읽는다(거절은 인시던트를 찾은 뒤에만 난다). rollback 이 먼저인 것은
    _live_actor 의 app_users 잠금을 놓기 위해서다 — 따로 쓰는 세션의 FK 확인이 그 잠금을 기다리면 요청과
    서로를 기다린다. DB 쓰기 실패는 record_detached 가 앱 로그로 남기고, 호출부는 원래 409 를 그대로 올린다.
    """
    tenant_id = incidents_repo.get_incident(db, incident_id).tenant_id
    db.rollback()
    platform_event_log.record_detached(
        session_factory,
        PlatformEventAction.ACTION_BLOCK,
        actor,
        outcome=PlatformEventOutcome.DENIED,
        tenant_id=tenant_id,
        target_id=incident_id,
        details={"reason_code": ErrorCode.TENANT_SUSPENDED.value},
    )


def resolve_incident(
    db: Session,
    incident_id: str,
    resolution: ResolutionJudgement,
    *,
    resolution_note: str | None = None,
    scope: TenantScope = ALL_TENANTS,
    actor: Actor | None = None,
    audit_actor: audit_repo.Actor | None = None,
) -> bool:
    """관제자 종료 처리 — (행위자 재판정) → 범위 → 테넌트 정지 → 상태 확인 → 잔여 제안 무효화
    → RESOLVED 전이.

    True면 이번 요청이 종료를 확정한 것, False면 이미 종료돼 있던 건이다. 후자는
    처음 저장된 판단을 유지한다 — Idempotency Key 없이 재요청이 안전한 이유이고,
    나중 요청이 판단을 덮어쓰지 않는 것은 먼저 내린 판단이 기록이기 때문이다.

    출발 상태를 AWAITING_APPROVAL로 전제하지 않고 잠근 뒤 실제 상태를 본다 —
    허용 집합은 INCIDENT_RESOLVABLE_STATUSES(schemas/incidents.py)다.

    scope · actor · audit_actor 는 reserve_execution 과 같다. 정지 테넌트의 종료는 고객사(TENANT) 행위자에게만
    409 다 — 플랫폼 계정(중앙 관리자 · 범위 안의 담당자)은 해지한 고객의 열린 인시던트를 정리한다(packages/
    schemas/api/tenants.py 머리말). 그래서 범위가 아니라 계정 종류로 가른다 — 담당자의 범위는 전체가 아니어도
    플랫폼 운영자다. 이미 종료된 건의 재요청도 정지 뒤 자리라 고객사 행위자에게는 409 다. actor 없는 서버 내부
    호출은 고객사 행위자가 아니다(audit_actor 로 가르지 않는다).

    종료를 확정한 요청만 같은 트랜잭션에 감사 기록을 남긴다(T-2 · #544). HTTP(actor)는 같은 자리에 플랫폼
    활동 로그 INCIDENT_RESOLVE(전 · 후 상태)도 남긴다(#589) — 거절 · 이미 종료는 남기지 않는다.
    """
    context = _write_context(
        db,
        scope=scope,
        actor=actor,
        audit_actor=audit_actor,
        feature=FeaturePermission.RESOLVE_INCIDENT,
    )
    incident = incidents_repo.lock_incident(db, incident_id)
    if incident is None:
        raise ApiError(ErrorCode.INCIDENT_NOT_FOUND)
    if not context.scope.covers(incident.tenant_id):
        # 잠금 뒤 다시 본 범위 — 그 사이 배정이 회수된 경우도 여기다. 있는데 범위 밖(#589 B)
        raise OutOfScopeError(ErrorCode.INCIDENT_NOT_FOUND)
    if context.customer and _tenant_suspended(db, incident.tenant_id):
        raise ApiError(ErrorCode.TENANT_SUSPENDED)
    if incident.status is IncidentStatus.RESOLVED:
        return False
    if incident.status not in INCIDENT_RESOLVABLE_STATUSES:
        raise ApiError(ErrorCode.INCIDENT_NOT_RESOLVABLE)

    executions = executions_repo.list_by_incident(db, incident_id)
    if any(item.status in EXECUTION_NON_TERMINAL_STATUSES for item in executions):
        raise ApiError(ErrorCode.INCIDENT_NOT_RESOLVABLE)
    # 분석이 결과를 더 만들 수 있는 동안에는 사용자 종료를 확정하지 않는다.
    # High 선차단이 실패해 분석 전에 FAILED가 된 건(FAILED + PENDING)은 분석 스캔이
    # 계속 집고(incidents_repo.list_pending_agent_analysis) 분석 저장도 FAILED에서
    # 받으므로(record_agent_analysis) 이 게이트는 분석이 끝나면 풀린다. (Issue #447)
    # 정지 테넌트는 그 분석을 시작하지 않으므로(ADR-0012 §3 ①) 게이트가 정지 동안 풀리지 않는다 —
    # 선차단이 끝난 건의 플랫폼 정리만 예외로 받는다(_held_analysis_cleanup).
    if (
        incident.category is IncidentCategory.SECOPS
        and incident.agent_invocation_status not in AGENT_TERMINAL_STATUSES
        and not _held_analysis_cleanup(db, incident, executions)
    ):
        raise ApiError(ErrorCode.INCIDENT_NOT_RESOLVABLE)

    previous_status = incident.status
    # 남은 제안을 함께 정리한다 — 상세 응답 계약이 RESOLVED에 빈 제안 목록을
    # 요구하므로(api/incidents.py), 두고 가면 종료 직후 조회가 500이 된다
    _invalidate_executable_candidates(db, incident_id)

    moved = incidents_repo.resolve_incident(
        db,
        incident_id,
        expected=incident.status,
        resolution=resolution,
        resolution_note=resolution_note,
    )
    if not moved:
        # 행을 잠그고 들어왔으므로 여기까지 와서 전이가 실패할 이유가 없다. 그래도
        # 통과시키지 않는다 — 제안만 무효화된 채 상태가 남는다. commit 없이 예외를
        # 던지므로 세션 정리에서 되돌아간다(여기서 rollback하지 않는 이유다)
        raise ApiError(ErrorCode.INCIDENT_NOT_RESOLVABLE)
    audit_repo.record_incident_resolved(db, incident_id, resolution, context.audit_actor)
    if context.event_actor is not None:
        platform_events_repo.record_platform_event(
            db,
            PlatformEventAction.INCIDENT_RESOLVE,
            context.event_actor,
            tenant_id=incident.tenant_id,
            target_id=incident.incident_id,
            details={"before": previous_status.value, "after": IncidentStatus.RESOLVED.value},
        )

    db.commit()
    db.refresh(incident)  # UPDATE가 바꾼 상태·판단을 응답 조립 전에 되읽는다
    return True


def _held_analysis_cleanup(
    db: Session, incident: models.Incident, executions: Sequence[models.ActionExecution],
) -> bool:
    """정지로 시작하지 못한 분석이 남은 SecOps 건을 플랫폼 운영자가 닫는 자리인가(ADR-0012 §3).

    High 선차단이 기록되고 끝나(진행 중 실행 없음 — 호출부가 먼저 본다) FAILED · AWAITING_CLOSURE 에 선 건의
    분석이 대기(PENDING)인 채 테넌트가 정지된 경우뿐이다. 선점된 분석(IN_PROGRESS)은 결과를 더 낼 수 있어
    받지 않는다. 고객사 행위자는 호출부의 정지 관문이 먼저 409 로 막으므로 여기 오는 것은 플랫폼 운영자다.
    분석 기록은 만들지 않는다 — 대기 그대로 닫히고, 닫힌 건은 선점되지 않는다(claim_agent_invocation).
    """
    return (
        incident.agent_invocation_status is AgentInvocationStatus.PENDING
        and incident.status in (IncidentStatus.FAILED, IncidentStatus.AWAITING_CLOSURE)
        and any(item.trigger_source is TriggerSource.PRE_MITIGATION_0_5S for item in executions)
        and _tenant_suspended(db, incident.tenant_id)
    )


def _invalidate_executable_candidates(db: Session, incident_id: str) -> None:
    """지금 EXECUTABLE인 제안을 INVALIDATED로 옮긴다 — 종료와 자동 격리 타임아웃이 쓴다.

    그 시점의 제안에만 걸린다. 이후 새로 생긴 제안과 복구 접수는 막지 않는다.
    """
    for candidate in incidents_repo.list_candidates(
        db, incident_id, status=CandidateStatus.EXECUTABLE
    ):
        incidents_repo.update_candidate_status(
            db,
            candidate.candidate_id,
            expected=CandidateStatus.EXECUTABLE,
            next_status=CandidateStatus.INVALIDATED,
        )


# --- 자동 대응 접수 (Issue #447 · #598) -----------------------------------------
#
# 사람 승인 없이 서버가 시작하는 EC2_ISOLATE — High 즉시 선차단(PRE_MITIGATION_0_5S)과
# Medium 1분 미응답 만료(TIMEOUT_ISOLATION_1M) — 의 **접수**다. AWS를 부르지 않는다.
# 보호 High는 격리를 생략하고 주 THREAT가 TARGET인 출발지 /32 차단만 별도로 접수한다.
#
#   - 가드레일 4단계는 호출부가 미리 발급한 execution_id로 트랜잭션 밖에서 먼저 돌린다
#     (④가 AWS 호출이다). 여기는 그 판정을 받아 같은 ID의 실행과 판정 기록을 함께
#     남긴다. 판정 행은 실행을 FK로 가리키므로 접수에 이긴 쪽만 저장되고, 진 쪽의
#     명령·판정은 남지 않는다.
#   - PASS면 검증된 명령을 실행 행에 싣고 IN_PROGRESS로 접수한다. 이 실행에는 후보가
#     없으므로 실행 단계는 행의 validated_command만 읽는다.
#   - FAIL도 남긴다. 실행은 같은 트랜잭션에서 FAILED(종료 시각·거절 요약)로 확정되고
#     판정도 함께 저장된다 — 거절된 실행이 IN_PROGRESS로 보이는 순간은 없다. 남기지
#     않으면 High 분석 입력이 "시도해 거절됐다"와 "시도하지 않았다"를 가를 수 없고,
#     같은 기한이 주기마다 같은 거절을 되풀이한다.
#   - 관문은 Incident 행 잠금이다. 승인 접수(reserve_execution)·종료(resolve_incident)도
#     같은 행을 먼저 잠그므로 같은 승인 대기는 먼저 commit한 한쪽만 처리된다. 잠근 뒤
#     발동 조건을 다시 판정하고 실행·판정·제안 무효화·상태 전이를 한 번에 commit한다.
#   - 중복 방지는 시스템 실행의 deduplication_key 유니크 제약이다. 거절된 시도도 키를
#     차지하므로 발동 출처마다 Incident당 한 번만 시도한다 — 거절을 재시도하지 않는다.
#   - 타임아웃이 이기면 판정과 무관하게 남은 EXECUTABLE 제안을 INVALIDATED로, response_mode를
#     TIMEOUT_ISOLATION_1M으로 옮긴다. 뒤늦은 승인은 기존 409 PROPOSAL_NOT_EXECUTABLE,
#     격리 진행 중의 종료는 409 INCIDENT_NOT_RESOLVABLE로 떨어진다. 그 뒤 새로 생긴
#     제안과 복구 접수는 막지 않는다.
#   - 승인 대기 시각(agent_wait_started_at·response_deadline_at)은 쓰지도 지우지도 않는다.


@unique
class AutoIsolationSkipReason(str, Enum):
    """접수하지 않은 이유 — 위에서부터 판정한다."""

    ALREADY_RESERVED = "ALREADY_RESERVED"        # 같은 출처의 다른 시도가 먼저 commit됐다
    RISK_NOT_ELIGIBLE = "RISK_NOT_ELIGIBLE"      # 초기 위험도·현재 대응 경로가 출처와 다르다
    STATUS_NOT_ELIGIBLE = "STATUS_NOT_ELIGIBLE"  # 발동할 수 있는 Incident 상태가 아니다
    WAIT_NOT_STARTED = "WAIT_NOT_STARTED"        # 저장된 응답 기한이 없다
    WAIT_NOT_DUE = "WAIT_NOT_DUE"                # 응답 기한이 아직 지나지 않았다
    USER_RESPONDED = "USER_RESPONDED"            # 관제자 승인 실행이 이미 commit돼 있다
    # 테넌트가 정지됐다 — 원격 회수(ADR-0012 §3 · T-4). 끄기보다 먼저 판정한다
    TENANT_SUSPENDED = "TENANT_SUSPENDED"
    # 테넌트가 자동 조치를 껐다 — 또는 그 기한이 꺼진 동안 지났다(T-6 · #514). 사람 승인은 그대로 받는다
    AUTO_ACTION_DISABLED = "AUTO_ACTION_DISABLED"
    # 위협 유형이 자동 발동 대상이 아니다(#588 Q2 · AUTO_ISOLATION_EXCLUDED_EVENT_TYPES)
    THREAT_TYPE_NOT_ELIGIBLE = "THREAT_TYPE_NOT_ELIGIBLE"
    PROTECTED_TAG = "PROTECTED_TAG"
    # 같은 인스턴스에 끝나지 않은 다른 실행이 있다(T-10 · #595). 다운사이징이 정지 · 기동 · 원복하는 도중에
    # 격리가 SG 를 바꿔 끼우면 서로 덮어쓴다. 아무것도 쓰지 않으므로 Medium 은 다음 감시 주기에 다시 시도한다
    TARGET_EXECUTION_IN_PROGRESS = "TARGET_EXECUTION_IN_PROGRESS"


@dataclass(frozen=True)
class AutoIsolationReservation:
    """자동 격리 접수 1회의 결과. AWS 격리의 성공 여부는 담지 않는다.

    - execution_id·execution_status: 이 호출의 execution_id로 저장된 실행과 그 상태.
      created=True면 이번 호출이 commit했고, False면 같은 execution_id의 시도가 이미
      commit돼 있었다(재시도). 실행할 접수는 IN_PROGRESS뿐이다 — FAILED는 가드레일 거절
      기록이다.
    - skipped_reason: 실행을 저장하지 않았다. 보호 태그 생략은 활동 로그와 에스컬레이션을 남긴다.
      다른 시도가 이긴 경우(ALREADY_RESERVED)에도
      그 실행을 이 호출의 것으로 넘기지 않는다.
    - response_deadline_at: TIMEOUT 발동에서 잠근 행의 응답 기한(없으면 None).
    - occurred_at: created일 때 commit된 Incident.updated_at — 발행 시각이다.
    """

    incident_id: str
    execution_id: str | None = None
    execution_status: ExecutionStatus | None = None
    created: bool = False
    skipped_reason: AutoIsolationSkipReason | None = None
    response_deadline_at: datetime | None = None
    occurred_at: datetime | None = None

    def __post_init__(self) -> None:
        if (self.execution_id is None) == (self.skipped_reason is None):
            raise ValueError("자동 격리 결과는 실행 또는 건너뜀 사유 중 정확히 하나를 가집니다")
        if (self.execution_id is None) != (self.execution_status is None):
            raise ValueError("execution_status는 execution_id와 함께 옵니다")
        if self.created and self.execution_id is None:
            raise ValueError("접수를 만든 결과에는 실행이 있어야 합니다")
        if self.created != (self.occurred_at is not None):
            raise ValueError("occurred_at은 이번 호출이 접수를 commit한 경우에만 있습니다")


# 발동 출처 → (초기 위험도, 현재 대응 경로, Incident 상태). 잠근 뒤 이 셋을 다시 본다.
#   - High 선차단은 분석 전(ANALYZING)에만 — 분석이 끝나 제안이 붙은 뒤에는 관제자 판단이
#     먼저다. 선차단을 접수하면 상태가 바뀌므로 같은 건의 두 번째 발동도 여기서 걸린다.
#   - Medium 타임아웃은 승인 대기(AWAITING_APPROVAL)에서만. Low는 같은 AGENT_WAIT이고
#     기한이 저장돼 있어도 발동하지 않는다.
_AUTO_ISOLATION_ELIGIBILITY: dict[
    TriggerSource, tuple[RiskLevel, ResponseMode, IncidentStatus]
] = {
    TriggerSource.PRE_MITIGATION_0_5S: (
        RiskLevel.HIGH, ResponseMode.PRE_MITIGATION_0_5S, IncidentStatus.ANALYZING,
    ),
    TriggerSource.TIMEOUT_ISOLATION_1M: (
        RiskLevel.MEDIUM, ResponseMode.AGENT_WAIT, IncidentStatus.AWAITING_APPROVAL,
    ),
}

#: 자동 발동(High 선차단 · Medium 1분 격리)에서 빼는 위협 유형 — 인시던트에 묶인 위협 이벤트의 유형으로 본다.
#: GuardDuty 탐지는 1차에 인시던트와 조치 후보까지만 간다(#588 Q2 · 2026-11-09 SEC 동의). 탐지는 관측이지 침해
#: 증거가 아니므로 보호 태그 예외(#598)가 있어도 자동 대응을 켜지 않는다. 초기 위험도 · 대응 경로는 다른 유형과
#: 같이 저장되므로(HIGH = PRE_MITIGATION_0_5S) 이 집합이 유일한 차이다. 보는 자리는 넷이다 — 사전 판정
#: (security/soar.prepare_isolation · AWS 를 부르기 전), 접수 관문(_auto_isolation_skip_reason · 잠근 뒤),
#: 화면 안내(pending_automatic_block), 타임아웃 감시 대상 조회(incidents_repo.list_expired_agent_waits).
AUTO_ISOLATION_EXCLUDED_EVENT_TYPES: frozenset[ThreatEventType] = frozenset({ThreatEventType.GUARDDUTY_FINDING})


def auto_isolation_excluded(db: Session, incident: models.Incident) -> bool:
    """이 인시던트의 위협 유형이 자동 발동에서 빠지는가(AUTO_ISOLATION_EXCLUDED_EVENT_TYPES). 읽기 전용이다."""
    return (
        incidents_repo.threat_event_type_of(db, incident.threat_event_id)
        in AUTO_ISOLATION_EXCLUDED_EVENT_TYPES
    )


_ISOLATE_TARGET_TYPE = executor.RUNBOOK_SPECS[
    RunbookId.RUNBOOK_EC2_ISOLATE.value
].resource_type


def auto_isolation_deduplication_key(
    trigger_source: TriggerSource, incident_id: str
) -> str:
    """자동 격리 시도 1건의 중복 방지 키 — 발동 출처마다 Incident당 한 번.

    Incident 단위로 충분한 것은 승인 대기가 Incident당 한 번뿐이기 때문이다
    (incidents_repo._user_approval_recorded 참조). 기한을 키에 넣지 않으므로 종료가 기한을
    지운 뒤에도 앞선 시도가 같은 키로 잡힌다. incident_id는 저장 정규형이어야 한다.
    """
    return f"{trigger_source.value}:{incident_id}"


def _ec2_instance_id(arn: str) -> str | None:
    """EC2 인스턴스 ARN이면 인스턴스 ID. 다른 자원을 인스턴스로 옮겨 읽지 않는다."""
    target = parse_arn(arn)
    if (
        target is None
        or target.service != "ec2"
        or target.resource_type != _ISOLATE_TARGET_TYPE
    ):
        return None
    return target.resource_id


def _guarded_isolation_command(
    execution_id: str,
    validated_command: dict | None,
    guardrail_result: GuardrailValidationResult,
) -> guardrails.AutoIsolationCommand | None:
    """호출부가 넘긴 판정·명령의 계약 확인. DB를 보지 않는다. 어긋나면 ValueError.

    FAIL은 명령이 없어야 하고(None을 돌려준다), PASS는 AUTO_ISOLATION 명령 계약과
    자기 일관성(instance_id = target_arn의 인스턴스, evidence_id = 첫 근거)을 지켜야 한다.
    """
    if canonical_id(execution_id) != execution_id:
        raise ValueError("execution_id는 정규형 UUID 문자열이어야 합니다")
    if guardrail_result.result is GuardrailDecision.FAIL:
        if validated_command is not None:
            raise ValueError("가드레일 거절 판정에는 실행 명령을 싣지 않습니다")
        return None
    if validated_command is None:
        raise ValueError("가드레일 PASS 판정에는 검증된 실행 명령이 필요합니다")
    command = guardrails.AutoIsolationCommand.model_validate(validated_command)
    if _ec2_instance_id(command.target_arn) != command.parameters.instance_id:
        raise ValueError("자동 격리 명령의 instance_id가 target_arn의 EC2 인스턴스와 다릅니다")
    if command.parameters.evidence_id != command.evidence_ids[0]:
        raise ValueError("자동 격리 명령의 evidence_id가 evidence_ids의 첫 항목과 다릅니다")
    return command


def _check_isolation_target(
    db: Session,
    incident: models.Incident,
    command: guardrails.AutoIsolationCommand | None,
) -> None:
    """대상은 Incident의 EC2 인스턴스 자체뿐이다. 근거도 그 Incident의 것이어야 한다."""
    if _ec2_instance_id(incident.subject_arn) is None:
        raise ValueError(
            "자동 격리는 EC2 인스턴스 Incident만 대상입니다 — 다른 자원을 인스턴스로 옮겨 격리하지 않습니다"
        )
    if command is None:
        return
    if command.target_arn != incident.subject_arn:
        raise ValueError("자동 격리 명령의 대상이 Incident 대상과 다릅니다")
    known = {
        row.evidence_id
        for row in incidents_repo.list_evidence(db, incident.incident_id)
    }
    if not set(command.evidence_ids) <= known:
        raise ValueError("자동 격리 명령의 근거가 이 Incident의 근거가 아닙니다")


def automatic_trigger_block(
    tenant: models.Tenant | None,
    *,
    trigger_source: TriggerSource,
    received_at: datetime,
    response_deadline_at: datetime | None,
) -> AutoIsolationSkipReason | None:
    """테넌트가 이 자동 발동을 막는가 — 막으면 사유, 아니면 None. (T-6 · #514)

    사전 판정(security/soar.prepare_isolation · AWS 를 부르기 전)과 접수 관문(reserve_auto_isolation ·
    잠근 뒤)이 같은 함수를 쓴다. 막는 것은 서버가 사람 없이 시작하는 발동뿐이다 — 수집 · 분석 · 관제자
    승인 실행 · 자동 원복은 이 함수를 지나지 않는다.
      - 테넌트 없음(tenant_id NULL · MVP 단일 계정 기록)은 막지 않는다 — 지금 동작 그대로다.
      - 정지(SUSPENDED)면 막는다 — 끄기보다 먼저다. 원격 회수(ADR-0012 §3 ①)는 자동 조치 설정과
        무관하게 새 발동을 막고 다시 켜도 풀리지 않으므로, 「왜 안 했나」의 답은 더 바깥의 상태여야 한다.
      - 꺼져 있으면 막는다.
      - **그 발동을 정한 시각**이 마지막으로 다시 켠 시각 이전이면 막는다 — 꺼진 동안의 판단을 다시 켠
        순간 사람 없이 실행하지 않게. 정한 시각은 High 선차단이 접수 시각(received_at = Incident
        created_at), Medium 1분 격리가 응답 기한이다. High 도 접수 때 한 번만 시도되지 않는다 — 분석
        스캔이 선점할 때마다 ANALYZING 인 High 에 선차단을 다시 건다(agent_dispatcher._dispatch_one ·
        선점 회수로 되풀이될 수 있다).
    시작 전 예약(단계 0건)의 정지 관문은 이 함수가 아니라 refuse_start_if_tenant_suspended 다.
    """
    if tenant is None:
        return None
    if tenant.status is TenantStatus.SUSPENDED:
        return AutoIsolationSkipReason.TENANT_SUSPENDED
    if not tenant.auto_action_enabled:
        return AutoIsolationSkipReason.AUTO_ACTION_DISABLED
    resumed_at = tenant.auto_action_resumed_at
    if resumed_at is None:
        return None
    decided_at = (
        received_at if trigger_source is TriggerSource.PRE_MITIGATION_0_5S else response_deadline_at
    )
    if decided_at is not None and decided_at <= resumed_at:
        return AutoIsolationSkipReason.AUTO_ACTION_DISABLED
    return None


def pending_automatic_block(
    db: Session, incident: models.Incident
) -> AutoIsolationSkipReason | None:
    """이 건의 자동 발동이 막힌 사유. 접수 관문과 감시 제외 기록을 따르는 읽기 전용 조회다. (#521, #598)

    인시던트 상세의 auto_isolation_block 원천이다. 테넌트 관문이 보호 판정보다 우선한다.
    「지금 걸릴 발동」은 접수 관문이
    잠근 뒤 보는 발동 조건(_AUTO_ISOLATION_ELIGIBILITY · 위험도 · 대응 경로 · 상태)으로 고른다 —
    그 밖의 건(Low · 분석 뒤 High · 이미 발동한 건 · FINOPS)은 None 이다. 잠그지 않는다.
    이미 에스컬레이션한 건(High · Medium)은 보호 태그가 사라져도 관문이 보호로 보므로 실행을 예고하지 않는다.
    서버 후보만 있어 자동 응답 기한을 시작하지 않은 건도 실행을 예고하지 않는다.
    """
    trigger_source = next(
        (
            source
            for source, (risk_level, response_mode, status) in _AUTO_ISOLATION_ELIGIBILITY.items()
            if incident.initial_risk_level is risk_level
            and incident.response_mode is response_mode
            and incident.status is status
        ),
        None,
    )
    if trigger_source is None:
        return None
    reason = automatic_trigger_block(
        None if incident.tenant_id is None else db.get(models.Tenant, incident.tenant_id),
        trigger_source=trigger_source,
        received_at=incident.created_at,
        response_deadline_at=incident.response_deadline_at,
    )
    if reason is AutoIsolationSkipReason.TENANT_SUSPENDED:
        return reason
    if auto_isolation_excluded(db, incident):
        return AutoIsolationSkipReason.THREAT_TYPE_NOT_ELIGIBLE
    if reason is not None:
        return reason
    reason = protected_auto_isolation_reason(db, incident)
    if reason is not None:
        return reason
    if (
        trigger_source is TriggerSource.TIMEOUT_ISOLATION_1M
        and incident.response_deadline_at is None
    ):
        return AutoIsolationSkipReason.WAIT_NOT_STARTED
    return None


def protected_auto_isolation_reason(
    db: Session, incident: models.Incident,
) -> AutoIsolationSkipReason | None:
    """보호 자산의 자동 격리 생략 사유. 쓰기·AWS 호출은 없다.

    보호로 생략해 관제자에게 넘긴 건(PROTECTED_TARGET_ESCALATION 기록)은 그 뒤 태그·정책이 보호를 풀어도
    보호로 본다 — 「자동 격리를 생략하고 승인을 기다린다」고 알린 건을 사람 없이 격리하지 않는다. 격리는
    승인 후보(_protected_isolation_offer)로만 남는다. 기록이 없으면 수집된 태그·테넌트 정책을 FinOps와 같은
    규칙으로 판단한다. 기록은 Incident 잠금 안에서만 쓰이므로 잠근 뒤 다시 보는 관문은 앞선 기록을 놓치지 않는다.
    """
    if _protected_isolation_recorded(db, incident.incident_id):
        return AutoIsolationSkipReason.PROTECTED_TAG
    asset = assets_repo.get_asset_by_arn(db, incident.subject_arn)
    if asset is None:
        return None
    # 사전 판정 때 읽은 ORM 객체가 남아 있어도 접수 관문은 DB의 현재 관측을 다시 본다.
    db.refresh(asset)
    if asset.asset_type is not AssetType.EC2:
        return None
    policies = rule_engine._tag_policies_by_asset(db, [asset])
    if rule_engine._is_prod((asset.spec or {}).get("tags", {}), policies.get(asset.asset_id)):
        return AutoIsolationSkipReason.PROTECTED_TAG
    return None


def _auto_isolation_skip_reason(
    db: Session,
    incident: models.Incident,
    trigger_source: TriggerSource,
    now: datetime,
) -> AutoIsolationSkipReason | None:
    """잠근 행으로 발동 조건을 다시 본다. 발동할 수 있으면 None."""
    risk_level, response_mode, status = _AUTO_ISOLATION_ELIGIBILITY[trigger_source]
    if (
        incident.initial_risk_level is not risk_level
        or incident.response_mode is not response_mode
    ):
        return AutoIsolationSkipReason.RISK_NOT_ELIGIBLE
    if auto_isolation_excluded(db, incident):
        return AutoIsolationSkipReason.THREAT_TYPE_NOT_ELIGIBLE
    if incident.status is not status:
        return AutoIsolationSkipReason.STATUS_NOT_ELIGIBLE
    if trigger_source is TriggerSource.PRE_MITIGATION_0_5S:
        return protected_auto_isolation_reason(db, incident)
    if incident.response_deadline_at is None:
        return AutoIsolationSkipReason.WAIT_NOT_STARTED
    if incident.response_deadline_at > now:
        return AutoIsolationSkipReason.WAIT_NOT_DUE
    # 상태만 보면 승인한 실행이 끝나 다른 제안이 남은 건이 다시 승인 대기로 보인다
    if incidents_repo.user_approval_recorded(db, incident.incident_id):
        return AutoIsolationSkipReason.USER_RESPONDED
    return protected_auto_isolation_reason(db, incident)


def _existing_auto_isolation(
    db: Session,
    existing: models.ActionExecution,
    *,
    execution_id: str,
    deadline: datetime | None,
) -> AutoIsolationReservation:
    """같은 키의 시도가 이미 commit돼 있다. 같은 execution_id면 재시도, 아니면 진 쪽이다."""
    incident_id = existing.incident_id
    existing_id = existing.execution_id
    existing_status = existing.status
    db.rollback()  # Incident 잠금을 놓는다. 이 호출은 아무것도 쓰지 않았다
    if existing_id == execution_id:
        return AutoIsolationReservation(
            incident_id=incident_id,
            execution_id=existing_id,
            execution_status=existing_status,
            response_deadline_at=deadline,
        )
    logger.info(
        "auto_isolation_already_reserved",
        extra={
            "incident_id": incident_id,
            "execution_id": existing_id,
            "attempt_execution_id": execution_id,
        },
    )
    return AutoIsolationReservation(
        incident_id=incident_id,
        skipped_reason=AutoIsolationSkipReason.ALREADY_RESERVED,
        response_deadline_at=deadline,
    )


def _protected_isolation_recorded(db: Session, incident_id: str) -> bool:
    return any(
        row.kind == notification_events.EventKind.PROTECTED_TARGET_ESCALATION.value
        for row in notification_events_repo.list_by_incident(db, incident_id)
    )


@dataclass(frozen=True)
class ProtectedSourceBlock:
    target_arn: str
    network_acl_id: str
    cidr_block: str
    evidence_id: str

    def payload(self, rule_number: int) -> dict:
        return {
            "runbook_id": RunbookId.RUNBOOK_NACL_ADD_DENY.value,
            "target_arn": self.target_arn,
            "parameters": {
                "network_acl_id": self.network_acl_id,
                "rule_number": rule_number,
                "cidr_block": self.cidr_block,
                "protocol": "tcp",
                "evidence_id": self.evidence_id,
            },
            "evidence_ids": [self.evidence_id],
        }


def protected_source_block_key(incident_id: str) -> str:
    return f"protected-source-block:{incident_id}"


def protected_source_block(
    db: Session, incident: models.Incident,
) -> ProtectedSourceBlock | None:
    """#598: 주 THREAT의 SSH 입력만 TARGET으로 확정한다. DB 조회만 수행한다."""
    if (
        incident.category is not IncidentCategory.SECOPS
        or incident.initial_risk_level is not RiskLevel.HIGH
        or incident.response_mode is not ResponseMode.PRE_MITIGATION_0_5S
        or incident.status is not IncidentStatus.ANALYZING
        or auto_isolation_excluded(db, incident)
        or incidents_repo.threat_event_type_of(
            db, incident.threat_event_id,
        ) is not ThreatEventType.SSH_BRUTE_FORCE
        or not _protected_isolation_recorded(db, incident.incident_id)
    ):
        return None
    threats = [
        row for row in incidents_repo.list_evidence(db, incident.incident_id)
        if row.evidence_type is EvidenceType.THREAT
    ]
    if len(threats) != 1:
        return None
    try:
        evidence = mappers.to_evidence_item(threats[0])
        content = evidence.content
        if not isinstance(content, ThreatEvidence):
            return None
        event, context = content.event, content.context
        if (
            event.event_type is not ThreatEventType.SSH_BRUTE_FORCE
            or event.threat_event_id != incident.threat_event_id
            or event.target_arn != incident.subject_arn
            or context is None
            or context.target_status != "available"
        ):
            return None
        source = IPv4Address(event.payload.source_ip)
        targets = secops_action_targets(context.target.asset)[RunbookId.RUNBOOK_NACL_ADD_DENY.value]
    except (ValidationError, ValueError):
        return None
    if len(targets) != 1:
        return None
    target = parse_arn(targets[0])
    owner = tenant_access_for(db, incident.tenant_id)
    if (
        assets_repo.get_asset_by_arn(db, targets[0]) is None
        or not in_owner_account(owner, targets[0])
    ):
        return None
    return ProtectedSourceBlock(targets[0], target.resource_id, f"{source}/32", evidence.evidence_id)


def reserve_protected_source_block(
    db: Session, incident_id: str, *, execution_id: str,
    source: ProtectedSourceBlock, rule_number: int,
    validated_command: dict | None, guardrail_result: GuardrailValidationResult,
) -> str | None:
    """잠금 뒤 서버 공급값과 허용 범위를 다시 대조하고 자동 차단을 인시던트당 한 번 접수한다."""
    if canonical_id(execution_id) != execution_id:
        raise ValueError("execution_id는 정규형 UUID 문자열이어야 합니다")
    command = None
    if guardrail_result.result is GuardrailDecision.PASS:
        command = guardrails.AutoNaclDenyCommand.model_validate(validated_command)
        if command.model_dump(mode="json") != source.payload(rule_number):
            raise ValueError("자동 차단 명령이 서버 공급값과 다릅니다")
    elif validated_command is not None:
        raise ValueError("가드레일 거절 판정에는 실행 명령을 싣지 않습니다")
    incident = incidents_repo.lock_incident(db, incident_id)
    if incident is None:
        raise ValueError(f"Incident를 찾을 수 없습니다: {incident_id}")
    key = protected_source_block_key(incident.incident_id)
    existing = executions_repo.get_by_deduplication_key(db, key)
    if existing is not None:
        existing_id = existing.execution_id
        db.rollback()
        return existing_id
    tenant = (
        None if incident.tenant_id is None
        else tenants_repo.read_tenant_for_share(db, incident.tenant_id)
    )
    if (
        automatic_trigger_block(
            tenant, trigger_source=TriggerSource.PRE_MITIGATION_0_5S,
            received_at=incident.created_at, response_deadline_at=incident.response_deadline_at,
        ) is not None
        or protected_source_block(db, incident) != source
        or rule_number in incidents_repo.list_open_nacl_rule_numbers(
            db, target_arns=[source.target_arn],
        ).get(source.target_arn, set())
        or _active_on_target(db, source.target_arn)
        # 진행 중 → SUCCESS 전이가 두 조회 사이에 끝나도 이 조회가 차단을 잡는다.
        # 완료 이력을 먼저 읽으면 대상 잠금 전의 낡은 판정으로 중복 접수할 수 있다.
        or executions_repo.has_unreleased_auto_source_block(
            db, tenant_id=incident.tenant_id,
            target_arn=source.target_arn, cidr_block=source.cidr_block,
        )
    ):
        db.rollback()
        return None
    execution = executions_repo.create_execution(
        db, execution_id=execution_id, incident_id=incident.incident_id,
        runbook_id=RunbookId.RUNBOOK_NACL_ADD_DENY, target_arn=source.target_arn,
        trigger_source=TriggerSource.PRE_MITIGATION_0_5S, deduplication_key=key,
        validated_command=None if command is None else command.model_dump(mode="json"),
    )
    audit_repo.record_execution_started(db, execution, audit_repo.SYSTEM)
    guardrails_repo.add_evaluation(
        db, validation_context=GuardrailValidationContext.AUTO_ISOLATION,
        result=guardrail_result, execution_id=execution_id,
        validated_command=None if command is None else command.model_dump(mode="json"),
    )
    if command is None:
        _settle_rejected_isolation(db, incident, execution_id, guardrail_result)
        _record_guardrail_block(db, incident.incident_id, incident.tenant_id, guardrail_result)
    else:
        _move_incident_to_in_progress(db, incident.incident_id)
        platform_events_repo.record_platform_event(
            db, PlatformEventAction.ACTION_AUTO_TRIGGER, platform_events_repo.SYSTEM,
            tenant_id=execution.tenant_id, target_id=execution_id,
        )
    db.commit()
    return execution_id


def _protected_isolation_offer(
    db: Session, incident: models.Incident,
) -> RunbookCandidateData | None:
    """현재 보호 판정 또는 이미 에스컬레이션한 사실로 승인 후보만 만든다. 실행 권한은 주지 않는다."""
    if (
        incident.category is not IncidentCategory.SECOPS
        or _ec2_instance_id(incident.subject_arn) is None
        or incident.initial_risk_level not in (RiskLevel.HIGH, RiskLevel.MEDIUM)
        or _tenant_suspended(db, incident.tenant_id)
    ):
        return None
    if _candidate_already_offered(db, incident.incident_id, RunbookId.RUNBOOK_EC2_ISOLATE) or any(
        row.runbook_id is RunbookId.RUNBOOK_EC2_ISOLATE
        for row in executions_repo.list_by_incident(db, incident.incident_id)
    ):
        return None
    if protected_auto_isolation_reason(db, incident) is None:
        return None
    threats = [
        row for row in incidents_repo.list_evidence(db, incident.incident_id)
        if row.evidence_type is EvidenceType.THREAT
    ]
    if len(threats) != 1:
        return None
    return RunbookCandidateData(
        candidate_id=str(uuid.uuid4()), incident_id=incident.incident_id,
        runbook_id=RunbookId.RUNBOOK_EC2_ISOLATE, target_arn=incident.subject_arn,
        parameters={}, evidence_ids=[threats[0].evidence_id],
        status=CandidateStatus.PENDING_VALIDATION,
        recommendation_basis=_protected_isolation_basis(incident, threats[0]),
    )


def _protected_isolation_basis(
    incident: models.Incident, threat: models.Evidence,
) -> IsolationRecommendationBasis | None:
    """후보가 가리킬 바로 그 근거 사본으로 한 번 판정한다. 후보 공급 여부는 바꾸지 않는다.

    사본이 계약과 달라 읽을 수 없으면 판정 기록 없이(None) 둔다 — 사유를 지어내지 않고, 분석 실패 기록
    (record_agent_analysis)과 후속 공급을 막지 않는다.
    """
    try:
        evidence = mappers.to_evidence_item(threat)
    except ValidationError:
        logger.warning(
            "protected_isolation_basis_unavailable",
            extra={"incident_id": incident.incident_id, "evidence_id": threat.evidence_id},
        )
        return None
    return isolation_recommendation.judge_protected_isolation(
        evidence,
        incident_id=incident.incident_id,
        subject_arn=incident.subject_arn,
        threat_event_id=incident.threat_event_id,
        target_arn=incident.subject_arn,
        evidence_ids=[threat.evidence_id],
        evaluated_at=datetime.now(UTC),
    )


def _record_protected_isolation(
    db: Session, incident: models.Incident, trigger_source: TriggerSource, now: datetime,
) -> bool:
    """Incident 잠금 안에서 생략·에스컬레이션을 함께 한 번만 기록한다. commit은 호출부 몫이다."""
    kind = notification_events.EventKind.PROTECTED_TARGET_ESCALATION
    if _protected_isolation_recorded(db, incident.incident_id):
        return False
    platform_events_repo.record_platform_event(
        db, PlatformEventAction.ACTION_BLOCK, platform_events_repo.SYSTEM,
        outcome=PlatformEventOutcome.DENIED, tenant_id=incident.tenant_id,
        target_id=incident.incident_id, details={"reason_code": AutoIsolationSkipReason.PROTECTED_TAG.value},
        occurred_at=now,
    )
    notification_events.record(
        db, incident=incident, kind=kind, phase=notification_events.EventPhase.CREATED,
        trigger_source=trigger_source, reason_code=AutoIsolationSkipReason.PROTECTED_TAG.value,
        occurred_at=now,
    )
    platform_events_repo.record_platform_event(
        db, PlatformEventAction.INCIDENT_ESCALATE, platform_events_repo.SYSTEM,
        tenant_id=incident.tenant_id, target_id=incident.incident_id,
        details={"trigger_reason": AutoIsolationSkipReason.PROTECTED_TAG.value},
        occurred_at=now,
    )
    return True


def record_protected_auto_isolation(
    db: Session, incident_id: str, *, trigger_source: TriggerSource, now: datetime,
) -> None:
    """AWS 사전 검사 없이 끝나는 보호 자산의 생략도 잠금·재판정 후 기록한다."""
    if trigger_source not in _AUTO_ISOLATION_ELIGIBILITY:
        raise ValueError(f"자동 격리 발동 출처가 아닙니다: {trigger_source}")
    try:
        incident = incidents_repo.lock_incident(db, incident_id)
        if incident is None:
            raise ValueError(f"Incident를 찾을 수 없습니다: {incident_id}")
        tenant = (
            None if incident.tenant_id is None
            else tenants_repo.read_tenant_for_share(db, incident.tenant_id)
        )
        reason = automatic_trigger_block(
            tenant, trigger_source=trigger_source, received_at=incident.created_at,
            response_deadline_at=incident.response_deadline_at,
        ) or _auto_isolation_skip_reason(db, incident, trigger_source, now)
        if reason is not AutoIsolationSkipReason.PROTECTED_TAG:
            db.rollback()
            return
        if _record_protected_isolation(db, incident, trigger_source, now):
            db.commit()
        else:
            db.rollback()
    except BaseException:
        db.rollback()
        raise


def _settle_rejected_isolation(
    db: Session,
    incident: models.Incident,
    execution_id: str,
    guardrail_result: GuardrailValidationResult,
) -> None:
    """거절된 시도를 같은 트랜잭션에서 FAILED로 확정하고 Incident를 남은 것에 맞춘다.

    Incident 목적 상태는 close_execution과 같은 규칙이다(_incident_status_after) — 진행 중
    실행·EXECUTABLE 제안이 없으면 FAILED다. 거절은 자산을 바꾸지 않았으므로 종료 대기가
    아니다.
    """
    if not executions_repo.update_execution_status(
        db,
        execution_id,
        expected=ExecutionStatus.IN_PROGRESS,
        next_status=ExecutionStatus.FAILED,
        error_summary=_guardrail_rejection_summary(guardrail_result),
        finished_at=datetime.now(UTC),
    ):
        raise ValueError(f"거절된 자동 격리 확정 실패: {execution_id}")
    target = _incident_status_after(
        db,
        incident.incident_id,
        closed_execution_id=execution_id,
        closed_status=ExecutionStatus.FAILED,
    )
    if target is incident.status:
        incidents_repo.touch_incident(db, incident.incident_id)
    elif not incidents_repo.update_incident_status(
        db, incident.incident_id, expected=incident.status, next_status=target
    ):
        raise ValueError(f"Incident 상태 전이 실패: {incident.incident_id}")


def _record_guardrail_block(
    db: Session, incident_id: str, tenant_id: str | None, result: GuardrailValidationResult
) -> None:
    """가드레일이 실행 전에 거절했다는 플랫폼 활동 로그(#589 ACTION_BLOCK · SYSTEM) — 호출부 트랜잭션 안.

    사유는 거절 단계의 사유 코드다. 그 코드는 계약상 선택이라(GuardrailStepResult) 없으면 거절 단계 이름을
    싣는다 — FAIL 이면 failed_step 은 늘 있다(GuardrailValidationResult).
    """
    failed = _guardrail_failed_step(result)
    reason = (
        failed.reason_code.value
        if failed is not None and failed.reason_code is not None
        else result.failed_step.value
    )
    platform_events_repo.record_platform_event(
        db,
        PlatformEventAction.ACTION_BLOCK,
        platform_events_repo.SYSTEM,
        outcome=PlatformEventOutcome.DENIED,
        tenant_id=tenant_id,
        target_id=incident_id,
        details={"reason_code": reason},
    )


def reserve_auto_isolation(
    db: Session,
    incident_id: str,
    *,
    trigger_source: TriggerSource,
    now: datetime,
    execution_id: str,
    validated_command: dict | None,
    guardrail_result: GuardrailValidationResult,
) -> AutoIsolationReservation:
    """자동 격리 시도 1건 — 입력 확인 → Incident 잠금 → 중복·발동 조건 재확인 → 저장·전이.

    호출부는 execution_id를 먼저 발급하고 그 ID로 AUTO_ISOLATION 가드레일 4단계를
    트랜잭션 밖에서 마친 뒤 부른다. PASS면 validated_command(AutoIsolationCommand 모양),
    FAIL이면 None을 넘긴다. now는 응답 기한과 비교하는 시각이다.

    입력이 계약과 다르면(판정·명령 불일치, EC2 인스턴스가 아닌 대상, 다른 대상·근거)
    ValueError다 — 아무것도 저장하지 않는다. 보호 태그 생략만 활동 로그·에스컬레이션을 기록하고,
    다른 생략은 아무것도 쓰지 않는다. 어느 쪽이든 잠금을 놓고 돌아온다.
    """
    if trigger_source not in _AUTO_ISOLATION_ELIGIBILITY:
        raise ValueError(f"자동 격리 발동 출처가 아닙니다: {trigger_source}")
    command = _guarded_isolation_command(execution_id, validated_command, guardrail_result)

    incident = incidents_repo.lock_incident(db, incident_id)
    if incident is None:
        raise ValueError(f"Incident를 찾을 수 없습니다: {incident_id}")
    _check_isolation_target(db, incident, command)
    incident_id = incident.incident_id  # 키는 저장 정규형으로 만든다
    is_timeout = trigger_source is TriggerSource.TIMEOUT_ISOLATION_1M
    deadline = incident.response_deadline_at if is_timeout else None

    key = auto_isolation_deduplication_key(trigger_source, incident_id)
    existing = executions_repo.get_by_deduplication_key(db, key)
    if existing is not None:
        return _existing_auto_isolation(
            db, existing, execution_id=execution_id, deadline=deadline
        )

    # 테넌트 관문이 맨 앞이다 — 「왜 안 했나」의 답이 가장 위에 있어야 한다. 행은 FOR SHARE 로 읽어
    # 끄기(PATCH)가 이 접수 commit 을 기다리게 한다. 잠금 순서는 Incident → 테넌트 하나뿐이다
    tenant = (
        None if incident.tenant_id is None
        else tenants_repo.read_tenant_for_share(db, incident.tenant_id)
    )
    reason = automatic_trigger_block(
        tenant, trigger_source=trigger_source, received_at=incident.created_at,
        response_deadline_at=incident.response_deadline_at,
    ) or _auto_isolation_skip_reason(db, incident, trigger_source, now)
    # 동시 실행 관문은 발동 조건 다음이다. 발동하지 않을 건에 대상 잠금을 잡지 않는다(T-10 · #595)
    if reason is None:
        busy = _active_on_target(db, incident.subject_arn)
        # 같은 출처의 앞선 시도가 대상을 차지하고 있으면 그것은 다른 실행이 아니라 이미 접수된 이 시도다.
        # 대상 사유로 건너뛰면 호출부(security/soar.py)가 승자 실행을 이어 보내지 않는다
        same_attempt = next((row for row in busy if row.deduplication_key == key), None)
        if same_attempt is not None:
            return _existing_auto_isolation(
                db, same_attempt, execution_id=execution_id, deadline=deadline
            )
        if busy:
            reason = AutoIsolationSkipReason.TARGET_EXECUTION_IN_PROGRESS
    if reason is not None:
        recorded = False
        if reason is AutoIsolationSkipReason.PROTECTED_TAG:
            try:
                recorded = _record_protected_isolation(db, incident, trigger_source, now)
                db.commit()
            except BaseException:
                db.rollback()
                raise
        else:
            db.rollback()
        if reason is not AutoIsolationSkipReason.PROTECTED_TAG or recorded:
            logger.info(
                "auto_isolation_skipped",
                extra={
                    "incident_id": incident_id,
                    "trigger_source": trigger_source.value,
                    "reason": reason.value,
                },
            )
        return AutoIsolationReservation(
            incident_id=incident_id,
            skipped_reason=reason,
            response_deadline_at=deadline,
        )

    stored_command = None if command is None else command.model_dump(mode="json")
    try:
        # SAVEPOINT로 감싸는 이유는 reserve_execution과 같다 — 제약 위반 뒤에도 재조회를
        # 이어 가야 한다. 같은 Incident의 시도는 잠금으로 직렬화되므로 이 제약은 최후 관문이다
        with db.begin_nested():
            execution = executions_repo.create_execution(
                db,
                execution_id=execution_id,
                incident_id=incident_id,
                runbook_id=RunbookId.RUNBOOK_EC2_ISOLATE,
                target_arn=incident.subject_arn,
                trigger_source=trigger_source,
                deduplication_key=key,
                validated_command=stored_command,
            )
    except IntegrityError:
        raced = executions_repo.get_by_deduplication_key(db, key)
        if raced is None:
            raise  # 중복 방지 키가 아닌 제약 위반(execution_id 충돌 등)이다
        return _existing_auto_isolation(
            db, raced, execution_id=execution_id, deadline=deadline
        )
    # 가드레일이 거절한 시도도 실행 행이 남으므로 기록한다 — 결과는 실행 상태가 말한다
    audit_repo.record_execution_started(db, execution, audit_repo.SYSTEM)

    guardrails_repo.add_evaluation(
        db,
        validation_context=GuardrailValidationContext.AUTO_ISOLATION,
        result=guardrail_result,
        execution_id=execution_id,
        validated_command=stored_command,
    )
    if is_timeout:
        # 판정과 무관하게 이 승인 대기는 끝났다 — 거절돼도 같은 기한을 다시 잡지 않는다
        _invalidate_executable_candidates(db, incident_id)
        if not incidents_repo.update_response_mode(
            db,
            incident_id,
            expected=ResponseMode.AGENT_WAIT,
            next_mode=ResponseMode.TIMEOUT_ISOLATION_1M,
        ):
            raise ValueError(f"대응 경로 전이 실패: {incident_id}")
    if command is None:
        _settle_rejected_isolation(db, incident, execution_id, guardrail_result)
    else:
        _move_incident_to_in_progress(db, incident_id)

    notification_events.record(
        db,
        incident=incident,
        execution=execution,
        kind=notification_events.EventKind.AUTO_ISOLATION,
        phase=notification_events.EventPhase.REQUESTED,
        trigger_source=trigger_source,
        execution_status=ExecutionStatus.IN_PROGRESS,
        occurred_at=execution.created_at,
    )
    if command is None:
        # 일반 close_execution을 거치지 않는 거절도 예약 트랜잭션 안에서 기록한다.
        db.refresh(execution)
        notification_events.record(
            db,
            incident=incident,
            execution=execution,
            kind=notification_events.EventKind.AUTO_ISOLATION,
            phase=notification_events.EventPhase.RESULT,
            outcome=notification_events.EventOutcome.REJECTED,
            trigger_source=trigger_source,
            execution_status=ExecutionStatus.FAILED,
            reason_code=next(
                (step.reason_code.value for step in guardrail_result.steps
                 if step.reason_code is not None),
                None,
            ),
            occurred_at=execution.finished_at,
        )
    # 플랫폼 활동 로그(#589) — 거절된 시도는 발동이 아니라 가드레일 거절이다(완료도 남기지 않는다)
    if command is None:
        _record_guardrail_block(db, incident.incident_id, incident.tenant_id, guardrail_result)
    else:
        platform_events_repo.record_platform_event(
            db,
            PlatformEventAction.ACTION_AUTO_TRIGGER,
            platform_events_repo.SYSTEM,
            tenant_id=execution.tenant_id,
            target_id=execution_id,
        )
    db.commit()
    # Core UPDATE는 세션이 든 객체를 갱신하지 않는다 — 결과·발행 값을 되읽는다
    db.refresh(execution)
    db.refresh(incident)
    logger.info(
        "auto_isolation_reserved",
        extra={
            "incident_id": incident_id,
            "execution_id": execution_id,
            "trigger_source": trigger_source.value,
            "execution_status": execution.status.value,
        },
    )
    return AutoIsolationReservation(
        incident_id=incident_id,
        execution_id=execution_id,
        execution_status=execution.status,
        created=True,
        response_deadline_at=deadline,
        occurred_at=incident.updated_at,
    )


# --- 스펙 JSON 백업 -------------------------------------------------------------


@dataclass(frozen=True)
class BackupOutcome:
    """record가 있으면 백업이 확보된 것 — AWS 변경 호출은 그 이후에만 시작한다."""

    record: models.BackupRecord | None = None
    created: bool = False  # False = 이미 결속돼 있던 백업을 그대로 쓴 것
    reason_code: PrecheckReasonCode | None = None
    detail: str | None = None

    @property
    def stored(self) -> bool:
        return self.record is not None


def _backup_failed(code: PrecheckReasonCode, detail: str) -> BackupOutcome:
    return BackupOutcome(reason_code=code, detail=detail)


def store_instance_spec_backup(db: Session, execution_id: str) -> BackupOutcome:
    """RIGHTSIZING 조치 직전 스펙 JSON 백업 — 캡처 → 저장 → 실행 결속 → commit.

    **AWS 변경 호출 이전에 commit까지 끝나야 한다.** 변경과 백업 기록 사이에서
    프로세스가 죽으면 인스턴스는 바뀐 채로 남고 되돌릴 값은 어디에도 없다 —
    REVERT_SIZE는 원복 타입을 백업 레코드에서만 로드하기 때문이다(ADR-0004
    롤백 공통 정책 ③). 그래서 이 함수는 호출부의 트랜잭션에 얹히지 않고
    스스로 커밋한다.

    실패를 ApiError로 던지지 않는다. 예약 이후의 실패는 HTTP 오류가 아니라
    Execution 상태로 전달하는 것이 공개 계약이다(schemas/api/errors.py) —
    호출부가 reason_code를 error_summary에 실어 실행을 FAILED로 끝낸다.

    같은 실행에 두 번 불러도 백업은 하나다. 재시도가 새 레코드를 만들면 "조치
    직전"이 아니라 "이미 바뀐 뒤"의 스펙이 원복 값이 되어, 원복이 아무것도
    되돌리지 못한다.
    """
    execution = executions_repo.lock_execution(db, execution_id)
    if execution is None:
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND,
            "실행 레코드를 찾을 수 없습니다",
        )
    if execution.runbook_id is not RunbookId.RUNBOOK_EC2_RIGHTSIZING:
        # 배선 오류다 — 스펙 JSON 백업을 쓰는 런북은 RIGHTSIZING 하나뿐이다
        # (schemas.backups.BackupType — ADR-0004 롤백 공통 정책 ③). 판정으로 삼키면
        # 다른 런북이 엉뚱한 백업 종류를 달고 조용히 진행된다.
        raise ValueError(
            f"스펙 JSON 백업 대상 런북이 아닙니다: {execution.runbook_id.value}"
        )
    if execution.backup_record_id is not None:
        return BackupOutcome(
            record=executions_repo.get_backup_record(db, execution.backup_record_id)
        )

    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "instance":
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            f"인스턴스 ARN이 아닙니다: {execution.target_arn}",
        )

    capture = backup.capture_instance_spec(target.resource_id, target.region)
    if not capture.captured:
        return _backup_failed(capture.reason_code, capture.detail or "")

    record = executions_repo.create_backup_record(
        db,
        execution_id=execution.execution_id,
        target_arn=execution.target_arn,
        backup_type=capture.backup_type,
        payload=capture.payload,
    )
    if not executions_repo.bind_backup_record(
        db, execution.execution_id, record.backup_record_id
    ):
        # 행을 잠그고 들어왔으므로 여기까지 오면 결속이 실패할 이유가 없다.
        # 그래도 통과시키지 않는다 — 결속되지 않은 백업은 원복이 찾지 못한다.
        db.rollback()
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_INVALID_STATE, "백업 레코드 결속 실패"
        )

    db.commit()
    return BackupOutcome(record=record, created=True)


def store_nacl_rule_index_backup(
    db: Session, execution_id: str, params: NaclAddDenyParameters
) -> BackupOutcome:
    """NACL_ADD_DENY 삽입 직전 규칙 index 백업 — 캡처 → 저장 → 실행 결속 → commit.

    **AWS 변경 호출 이전에 commit까지 끝나야 한다.** 규칙을 넣고 나면 그것이 우리가
    넣은 것인지 말해 줄 근거가 어디에도 없다 — NACL_RESTORE는 삭제 대상을 백업
    fingerprint로만 특정하므로(ADR-0004 롤백 공통 정책 ③, ADR-0008 §5), 백업 없이
    넣은 규칙은 되돌릴 수 없는 변경이 된다. store_instance_spec_backup과 같은 이유로
    호출부 트랜잭션에 얹히지 않고 스스로 커밋한다.

    **파라미터를 인자로 받는다.** 여기서 다시 해석하지 않는 이유는 백업이 가리키는
    규칙과 실제로 넣는 규칙이 같아야 하기 때문이다 — 같은 값을 두 번 해석하면 그
    사이에 후보나 명령이 바뀌었을 때 백업이 엉뚱한 슬롯을 가리키고, 그 어긋남은
    NACL_RESTORE가 규칙을 못 찾는 형태로 뒤늦게 드러난다.

    같은 실행에 두 번 불러도 백업은 하나다(ADR-0008 §1 ③).
    """
    execution = executions_repo.lock_execution(db, execution_id)
    if execution is None:
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND,
            "실행 레코드를 찾을 수 없습니다",
        )
    if execution.runbook_id is not RunbookId.RUNBOOK_NACL_ADD_DENY:
        # 배선 오류다 — 규칙 index 백업을 쓰는 런북은 NACL_ADD_DENY 하나뿐이다
        # (schemas.backups.BackupType). 판정으로 삼키면 다른 런북이 엉뚱한 백업
        # 종류를 달고 조용히 진행된다.
        raise ValueError(
            f"NACL 규칙 index 백업 대상 런북이 아닙니다: {execution.runbook_id.value}"
        )
    if execution.backup_record_id is not None:
        return BackupOutcome(
            record=executions_repo.get_backup_record(db, execution.backup_record_id)
        )

    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "network-acl":
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            f"NACL ARN이 아닙니다: {execution.target_arn}",
        )

    capture = backup.capture_nacl_rule_index(
        target.resource_id,
        target.region,
        rule_number=params.rule_number,
        cidr_block=params.cidr_block,
        protocol=params.protocol,
    )
    if not capture.captured:
        return _backup_failed(capture.reason_code, capture.detail or "")

    record = executions_repo.create_backup_record(
        db,
        execution_id=execution.execution_id,
        target_arn=execution.target_arn,
        backup_type=capture.backup_type,
        payload=capture.payload,
    )
    if not executions_repo.bind_backup_record(
        db, execution.execution_id, record.backup_record_id
    ):
        db.rollback()
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_INVALID_STATE, "백업 레코드 결속 실패"
        )

    db.commit()
    return BackupOutcome(record=record, created=True)


def store_sg_full_rules_backup(db: Session, execution_id: str) -> BackupOutcome:
    """SG_DELETE_ISOLATED 삭제 직전 전체 규칙 백업 — 캡처 → 저장 → 실행 결속 → commit. (Issue #368)

    **AWS 삭제 호출 이전에 commit까지 끝나야 한다.** SG를 지우고 나면 그 이름도 설명도
    규칙도 AWS에 다시 물을 수 없어, 삭제와 백업 기록 사이에서 프로세스가 죽으면
    `RUNBOOK_SG_RECREATE`가 되살릴 근거를 잃는다 — 그 런북은 복원 값을 백업 레코드에서만
    로드하고 복원 대상 SG ID조차 파라미터로 받지 않는다(ADR-0004 롤백 공통 정책 ③).
    store_instance_spec_backup과 같은 이유로 호출부 트랜잭션에 얹히지 않고 스스로 커밋한다.

    **파라미터를 받지 않는다.** 대상 SG는 실행의 target_arn 하나로 정한다 — 가드레일 ③이
    후보의 `group_id`와 target_arn을 이미 문자열 완전일치로 대조했으므로, 여기서 후보를
    다시 읽으면 대조를 통과한 값과 백업이 향하는 값이 갈릴 자리를 새로 만든다
    (run_ebs_delete_unattached_execution과 같은 결).

    같은 실행에 두 번 불러도 백업은 하나다(ADR-0008 §1 ③).
    """
    execution = executions_repo.lock_execution(db, execution_id)
    if execution is None:
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND,
            "실행 레코드를 찾을 수 없습니다",
        )
    if execution.runbook_id is not RunbookId.RUNBOOK_SG_DELETE_ISOLATED:
        # 배선 오류다 — SG 전체 규칙 백업을 쓰는 런북은 SG_DELETE_ISOLATED 하나뿐이다
        # (schemas.backups.BackupType). 판정으로 삼키면 다른 런북이 엉뚱한 백업 종류를
        # 달고 조용히 진행된다.
        raise ValueError(
            f"SG 전체 규칙 백업 대상 런북이 아닙니다: {execution.runbook_id.value}"
        )
    if execution.backup_record_id is not None:
        return BackupOutcome(
            record=executions_repo.get_backup_record(db, execution.backup_record_id)
        )

    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "security-group":
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            f"보안 그룹 ARN이 아닙니다: {execution.target_arn}",
        )

    capture = backup.capture_sg_full_rules(target.resource_id, target.region)
    if not capture.captured:
        return _backup_failed(capture.reason_code, capture.detail or "")

    record = executions_repo.create_backup_record(
        db,
        execution_id=execution.execution_id,
        target_arn=execution.target_arn,
        backup_type=capture.backup_type,
        payload=capture.payload,
    )
    if not executions_repo.bind_backup_record(
        db, execution.execution_id, record.backup_record_id
    ):
        db.rollback()
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_INVALID_STATE, "백업 레코드 결속 실패"
        )

    db.commit()
    return BackupOutcome(record=record, created=True)


def _prefetch_autoscaling_plans(db: Session) -> dict[str, AutoscalingExecutionPlan]:
    """#446 실행의 저장 계획을 **AWS 호출 전에** 전부 읽어 둔다(execution_id → 계획).

    캡처의 소유 대조(capture_scale_in_protection)가 이 dict만 쓰므로 AWS 호출 중에 DB 조회가
    끼지 않는다. 나이·개수로 자르지 않는다 — 자르면 오래 살아 있는 승인 ASG가 무관한 뒤 실행
    때문에 보호를 잃는다. 계약을 벗어난 계획은 건너뛴다(소유를 증명하지 못한 것이다).
    """
    plans: dict[str, AutoscalingExecutionPlan] = {}
    for execution_id, stored in executions_repo.list_autoscaling_plans(db):
        try:
            plans[execution_id] = AutoscalingExecutionPlan.model_validate(stored)
        except ValidationError:
            continue
    return plans


def _parse_protection_result(stored: dict | None) -> ScaleInProtectionResult | None:
    """저장된 보호 결과 → 계약 모델. 없거나 계약을 벗어나면 None(= 복원 근거 아님)."""
    if not stored:
        return None
    try:
        return ScaleInProtectionResult.model_validate(stored)
    except ValidationError:
        logger.warning("scale_in_protection_result_invalid")
        return None


def _store_protection_result(
    db: Session, execution_id: str, result: ScaleInProtectionResult
) -> None:
    """보호 결과를 실행 행에 덮어쓰고 commit한다(commit 소유는 이 워크플로). 잔여는 로그에도 남긴다.

    의미는 **한 번의 시도** 안의 "의도 → 최종 결과"다. 쓰기 직전 의도(UNKNOWN, 쓰기가 시작됐을 수
    있음)를 먼저 commit하고, 같은 시도의 최종 결과(확정 거절 포함)가 그것을 덮어쓴다. 단계를 남긴
    실행은 다시 돌리지 않으므로(ADR-0008) 시도 사이로 근거를 이어 붙이지 않는다.
    """
    executions_repo.set_scale_in_protection_result(
        db, execution_id, result.model_dump(mode="json")
    )
    db.commit()
    if result.residual:
        logger.warning(
            "scale_in_protection_residual",
            extra={
                "execution_id": execution_id,
                "phase": result.phase,
                "outcome": result.outcome,
                "reason": result.reason,
                "asg_name": result.asg_name,
            },
        )


def _best_effort_protection(
    db: Session, execution_id: str, action: Callable[[], ScaleInProtectionResult | None]
) -> None:
    """보조 조치 1회. **어떤 실패도 호출한 격리·해제의 결과를 바꾸지 않는다.**

    기록이 남지 못한 실패는 로그(CRITICAL)로만 남는다 — 이미 commit된 시도 의도 기록이 있으면
    그것이 잔여 근거다.
    """
    try:
        result = action()
        if result is not None:
            _store_protection_result(db, execution_id, result)
    except Exception:
        db.rollback()
        logger.critical(
            "scale_in_protection_unrecorded",
            extra={"execution_id": execution_id},
            exc_info=True,
        )


def _interrupted_protection_residual(
    db: Session,
    execution: models.ActionExecution,
    protection: ScaleInProtectionBackup | None,
    *,
    phase: str,
) -> None:
    """잔여 기록은 보조라 실패해도 판정(SUCCESS)을 막지 않는다 — 안쪽 함수의 설명을 본다.

    SAVEPOINT 안에서 쓴다: SQL 오류가 나도 바깥 트랜잭션은 살아 있어 이어지는 종료(close)가
    InFailedSqlTransaction 으로 깨지지 않는다.
    """
    try:
        with db.begin_nested():
            _add_interrupted_residual(db, execution, protection, phase=phase)
    except Exception:
        logger.critical(
            "scale_in_protection_residual_unrecorded",
            extra={"execution_id": execution.execution_id, "phase": phase},
            exc_info=True,
        )


def _add_interrupted_residual(
    db: Session,
    execution: models.ActionExecution,
    protection: ScaleInProtectionBackup | None,
    *,
    phase: str,
) -> None:
    """판정이 SUCCESS로 확정하는 끊긴 실행에서, 보조 조치 기록이 없을 때 잔여를 명시한다.

    **AWS를 부르지도 마저 하지도 않는다**(판정이 실행이 되지 않는다 — ADR-0008 §7). 결과만
    저장하며 commit은 close_execution이 한다. 옛 백업(None)은 UNKNOWN과 같다(ADR-0008 §8-1).
    보호가 필요 없던 경우(NOT_MANAGED)와,
    복원이라면 원본에 "쓰기가 시작됐을 수 있다"는 근거가 없던 경우는 남기지 않는다.
    """
    target = parse_arn(execution.target_arn)
    if target is None:
        return
    if (
        executions_repo.get_scale_in_protection_result(db, execution.execution_id)
        is not None
    ):
        return
    if phase == "PROTECT":
        needed = protection is None or protection.status in ("UNKNOWN", "MANAGED")
    else:
        parent = (
            _parse_protection_result(
                executions_repo.get_scale_in_protection_result(
                    db, execution.parent_execution_id
                )
            )
            if execution.parent_execution_id
            else None
        )
        needed = (
            protection is not None
            and protection.status == "MANAGED"
            and parent is not None
            and parent.may_have_changed_protection
        )
    if not needed:
        return
    result = ScaleInProtectionResult(
        phase=phase,
        outcome="NOT_ATTEMPTED",
        reason="EXECUTION_INTERRUPTED",
        asg_name=protection.asg_name if protection is not None else None,
        instance_id=target.resource_id,
        write_may_have_begun=False,
        residual=True,
        observed_at=datetime.now(UTC),
    )
    executions_repo.set_scale_in_protection_result(
        db, execution.execution_id, result.model_dump(mode="json")
    )
    logger.warning(
        "scale_in_protection_residual",
        extra={
            "execution_id": execution.execution_id,
            "phase": phase,
            "outcome": result.outcome,
            "reason": result.reason,
            "asg_name": result.asg_name,
        },
    )


def store_sg_and_tg_mapping_backup(
    db: Session, execution_id: str, params: Ec2IsolateParameters
) -> BackupOutcome:
    """EC2_ISOLATE 격리 직전 SG/TG 매핑 백업 — 캡처 → 저장 → 실행 결속 → commit.

    **AWS 변경 호출 이전에 commit까지 끝나야 한다.** 격리는 ENI의 SG를 덮어쓰고 TG에서
    대상을 빼므로, 그 뒤에는 원래 SG도 등록 포트도 AWS에 다시 물을 수 없다 —
    `RUNBOOK_EC2_UNISOLATE`는 원복 값을 백업 레코드에서만 로드한다(ADR-0004 롤백 공통 정책
    ③). store_instance_spec_backup과 같은 이유로 호출부 트랜잭션에 얹히지 않고 스스로 커밋한다.

    **파라미터를 인자로 받는다** — 등록을 확인할 TG가 `target_group_arn`이고, 그 값이
    가드레일 ④가 본 값과 같아야 하기 때문이다(store_nacl_rule_index_backup과 같은 이유).

    같은 실행에 두 번 불러도 백업은 하나다(ADR-0008 §1 ③). 두 번째 캡처는 이미 격리 SG가
    붙은 뒤의 값을 "조치 직전"으로 기록해, 해제가 격리 SG로 "복원"하게 된다.
    """
    execution = executions_repo.lock_execution(db, execution_id)
    if execution is None:
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND,
            "실행 레코드를 찾을 수 없습니다",
        )
    if execution.runbook_id is not RunbookId.RUNBOOK_EC2_ISOLATE:
        # 배선 오류다 — SG/TG 매핑 백업을 쓰는 런북은 EC2_ISOLATE 하나뿐이다
        # (schemas.backups.BackupType)
        raise ValueError(
            f"SG/TG 매핑 백업 대상 런북이 아닙니다: {execution.runbook_id.value}"
        )
    if execution.backup_record_id is not None:
        return BackupOutcome(
            record=executions_repo.get_backup_record(db, execution.backup_record_id)
        )

    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "instance":
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            f"인스턴스 ARN이 아닙니다: {execution.target_arn}",
        )

    # ASG 소유 대조용 저장 계획은 AWS 호출 전에 읽어 둔다 — 캡처 중에는 DB를 읽지 않는다
    plans = _prefetch_autoscaling_plans(db)
    # AWS 조회 중에는 실행 행 잠금·읽기 트랜잭션을 유지하지 않는다.
    # dispatcher의 실행 구간 잠금은 이 rollback/commit과 독립적이다.
    db.rollback()
    capture = backup.capture_sg_and_tg_mapping(
        target.resource_id,
        target.region,
        target_group_arn=params.target_group_arn,
        plan_lookup=plans.get,
    )
    if not capture.captured:
        return _backup_failed(capture.reason_code, capture.detail or "")

    execution = executions_repo.lock_execution(db, execution_id)
    if execution is None:
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND, "실행 레코드를 찾을 수 없습니다"
        )
    if execution.backup_record_id is not None:
        return BackupOutcome(
            record=executions_repo.get_backup_record(db, execution.backup_record_id)
        )
    record = executions_repo.create_backup_record(
        db,
        execution_id=execution.execution_id,
        target_arn=execution.target_arn,
        backup_type=capture.backup_type,
        payload=capture.payload,
    )
    if not executions_repo.bind_backup_record(
        db, execution.execution_id, record.backup_record_id
    ):
        db.rollback()
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_INVALID_STATE, "백업 레코드 결속 실패"
        )

    db.commit()
    trace = current_trace()
    if trace is not None and trace.execution_id == execution_id:
        trace.mark("backup_committed")
    return BackupOutcome(record=record, created=True)


# --- 실행 (Issue #211) ---------------------------------------------------------


@dataclass(frozen=True)
class ExecutionRunOutcome:
    """실행 1건의 결과. **종료 상태는 아직 DB에 없다.**

    실행 행은 IN_PROGRESS로 남아 있고, 여기 담긴 것은 종료 확정에 필요한 재료다 —
    성공 여부, 실패 분류(reason_code), 사람이 읽을 사유(error_summary), 그리고
    자산이 어디까지 바뀌었는지 말하는 단계 결과(steps).

    확정 여부는 succeeded 하나가 아니라 **succeeded와 단계 effect 둘**이 가른다.
    dispatcher.py가 여기서 바로 FAILED로 확정하는 것은 **변경 없이 실패한 경우뿐**
    이다(모든 단계가 NOT_APPLIED이거나 단계가 없음, close_execution). 단계 effect에
    APPLIED·PARTIAL·UNKNOWN이 하나라도 있으면 자산이 바뀐 채 끝난 실행이라 확정하지
    않는다 — FAILED는 계약상 "변경 없이 실패"라(schemas/executions.py 복구 가능 상태
    주석) 확정하면 관제자 복구 목록이 닫힌다.

    **성공도 확정하지 않는다** — 기동 요청 접수는 성공의 경계가 아니고 2/2 Status
    Check 결과가 SUCCESS와 ROLLBACK_INITIATED를 가르기 때문이다
    (services/aws/rollback.py, run_rightsizing_execution 참조). 확정하지 않은 두 갈래
    모두 실행은 IN_PROGRESS로 남고 그 판정은 rollback.py 몫이다. (Issue #232)

    deferred는 세 번째 갈래다 — **판정·대조를 못 해 자산을 만지지 않았다.** 원복
    실행이 상태 대조(ADR-0008 §3-2)에 필요한 조회에 실패한 경우이며, 실패로 확정하면
    되돌릴 것이 그대로 남은 자산에 "원복 실패"가 기록된다. 단계가 없으므로 재시도는
    처음부터 다시 한다. 재시도 상한과 소진 뒤의 처분은 record_verification_failure가
    정한다(Issue #249). (Issue #241)
    """

    succeeded: bool
    reason_code: PrecheckReasonCode | None = None
    error_summary: str | None = None
    steps: tuple[ExecutionStepResult, ...] = ()
    deferred: bool = False

    def __post_init__(self) -> None:
        if self.succeeded == (self.reason_code is not None):
            raise ValueError("실패에만 reason_code를 채웁니다")
        if self.deferred:
            if self.succeeded:
                raise ValueError("성공한 실행은 보류가 아닙니다")
            if self.steps:
                # 자산을 만졌으면 보류가 아니다 — 되돌릴 것이 남은 실패다
                raise ValueError("보류 결과에는 단계 기록이 없어야 합니다")


class TenantSuspendedBeforeStart(Exception):
    """시작 전 예약(단계 0건)의 테넌트가 정지돼 실행을 시작하지 않았다. (ADR-0012 §3)

    자산은 만지지 않았다. dispatcher 가 잡아 FAILED(변경 없이 실패)로 확정한다 — 예약 이후의
    거절은 HTTP 오류가 아니라 실행 상태로 전달한다(schemas/api/errors.py). 문구는 실행의
    error_summary 가 되며 dispatcher._failure_summary 와 같은 「코드: 사유」 꼴이다.
    """

    def __init__(self, tenant_id: str) -> None:
        super().__init__(
            f"{ErrorCode.TENANT_SUSPENDED.value}: 정지된 테넌트의 시작 전 예약은 시작하지 않습니다"
        )
        self.tenant_id = tenant_id


def refuse_start_if_tenant_suspended(
    db: Session, *, tenant_id: str | None, trigger_source: TriggerSource, lock: bool
) -> None:
    """단계 0건 실행의 시작 관문 — 대상 테넌트가 정지면 TenantSuspendedBeforeStart. (ADR-0012 §3)

    「시작」의 경계는 첫 단계 기록이다. 단계는 AWS 호출 직전에 commit 되므로(_step_recorder) 단계가
    없는 실행은 자산을 만지지 않았고, 정지 뒤에는 새 실행이라 시작하지 않는다. 두 자리가 같은 함수를
    부른다. 호출부가 트랜잭션을 소유한다(여기서 commit · rollback 하지 않는다).
      - lock=False — dispatcher 가 runner 에 넘기기 전의 사전 판정. 정지된 예약이 백업 캡처 같은 AWS
        읽기조차 하지 않게 한다. 잠그지 않는다 — 그 트랜잭션은 백업 캡처(AWS 호출)까지 이어지므로
        FOR SHARE 를 걸면 정지가 AWS 호출을 기다리게 된다.
      - lock=True — 첫 단계를 쓰는 트랜잭션 안(_step_recorder)의 결정적 경계. 테넌트 행을 FOR SHARE 로
        읽으므로(_tenant_suspended) 정지 UPDATE 는 첫 단계 commit 을 기다리고, 먼저 commit 된 정지는
        첫 단계 전에 보인다 — 정지와 시작 사이에 단계 없는 AWS 변경이 끼지 않는다.
      - 자동 원복(AUTO_ON_FAILURE)은 지나지 않는다 — 이미 바뀐 자산을 되돌리는 일이라 정지 뒤에 생겨도
        끝까지 돈다. 관제자 복구는 새 실행이다(접수는 _recoverable_origin 이 409 로 막는다).
      - 테넌트 없음(NULL · MVP 기록)은 막지 않는다.
    """
    if trigger_source is TriggerSource.AUTO_ON_FAILURE or tenant_id is None:
        return
    suspended = (
        _tenant_suspended(db, tenant_id)
        if lock
        else tenants_repo.get_tenant_status(db, tenant_id) is TenantStatus.SUSPENDED
    )
    if suspended:
        raise TenantSuspendedBeforeStart(tenant_id)


# 승인을 기다리는 동안 근거가 바뀌었는지 시작 직전에 다시 보는 런북. 자산 판정에서 나온 FinOps 후보
# 4종이다(T-10 · #595). 위협 이벤트에서 나온 NACL 차단은 판정이 없어 「위협이 아직 유효한가」를 따로
# 정해야 하고(#435 4-1), 롤백 3종은 실행 직전에 가드레일 4단계를 이미 다시 돌며, 자동 격리는 승인 대기가
# 없다.
_REVALIDATED_RUNBOOKS: frozenset[RunbookId] = frozenset(
    {
        RunbookId.RUNBOOK_EC2_RIGHTSIZING,
        RunbookId.RUNBOOK_EBS_DELETE_UNATTACHED,
        RunbookId.RUNBOOK_SG_DELETE_ISOLATED,
        RunbookId.RUNBOOK_EC2_ENABLE_AUTOSCALING,
    }
)
_CANDIDATE_VERDICTS: frozenset[str] = frozenset(v.value for v in INCIDENT_TRIGGERING_VERDICTS)

# 근거가 바뀌어 시작하지 않은 실행의 error_summary 앞머리. 정지 관문(TENANT_SUSPENDED)과 같은 「코드: 사유」
# 꼴이다. PrecheckReasonCode(DB enum · 가드레일 계약)에 넣지 않은 것은 가드레일 판정이 아니라 승인 뒤의
# 상태 변화이기 때문이다.
TARGET_CHANGED_BEFORE_START = "TARGET_CHANGED_BEFORE_START"


class TargetChangedBeforeStart(Exception):
    """승인 대기 중 제안 근거가 사라져 실행을 시작하지 않았다(T-10 · #595).

    자산은 만지지 않았다. dispatcher 가 잡아 FAILED(변경 없이 실패)로 확정한다. 예약 이후의 거절은
    HTTP 오류가 아니라 실행 상태로 전달한다(schemas/api/errors.py). 문구는 실행의 error_summary 가 된다.
    """

    def __init__(self, detail: str) -> None:
        super().__init__(f"{TARGET_CHANGED_BEFORE_START}: {detail}"[:1024])


def refuse_start_if_target_changed(db: Session, execution: models.ActionExecution) -> None:
    """단계 0건 FinOps 실행의 시작 관문. 근거가 사라졌으면 TargetChangedBeforeStart(T-10 · #595).

    가드레일은 AI 제안 직후 한 번 돈다(파일 머리말). 승인까지 몇 시간에서 며칠이 걸리는 사이 자산이
    지워졌거나 부하가 올라 더는 후보가 아니면, 그 제안은 지금의 자산에 대한 것이 아니다. 두 가지를 본다.
      - 대상 자산이 수집에서 사라졌다(absent_since. 그 유형을 실제로 관측한 회차가 못 본 시각).
      - 대상 자산의 최신 판정이 더는 COST_CANDIDATE · UNUSED 가 아니다(SKIP 포함).
    DB 만 읽고 잠그지 않는다. 판정은 수집 주기마다 새로 쌓이므로, 탐지 때의 판정이 아직 최신이면 그대로
    통과한다.

    확인할 근거가 없으면 막지 않는다. 자산 행이나 판정이 없는 기록(MVP 시드 · 수동 주입)은 지금 동작
    그대로다. 바뀐 것을 확인했을 때만 멈춘다. 관제자 승인(USER_APPROVAL)이고 후보에서 온 실행만 대상이다.
    """
    if (
        execution.runbook_id not in _REVALIDATED_RUNBOOKS
        or execution.trigger_source is not TriggerSource.USER_APPROVAL
        or execution.candidate_id is None
    ):
        return
    incident = incidents_repo.get_incident(db, execution.incident_id)
    if incident is None or incident.category is not IncidentCategory.FINOPS:
        return
    asset = assets_repo.get_asset_by_arn(db, incident.subject_arn)
    if asset is None:
        return
    if asset.absent_since is not None:
        raise TargetChangedBeforeStart(
            f"대상 자산이 {asset.absent_since.isoformat()}부터 수집에서 보이지 않습니다"
        )
    latest = assets_repo.latest_rule_evaluation(db, asset.asset_id)
    if latest is None or latest.verdict in _CANDIDATE_VERDICTS:
        return
    judged = latest.verdict or latest.skip_reason_code or latest.evaluation_status
    raise TargetChangedBeforeStart(
        f"대상 자산의 최신 판정({latest.evaluated_at.isoformat()})이 더는 조치 후보가 아닙니다: {judged}"
    )


def _detection_instance_type(db: Session, execution: models.ActionExecution) -> str | None:
    """다운사이징 목표 타입을 계산한 기준. 탐지 당시 ASSET 근거의 인스턴스 타입(T-10 · #595).

    목표 타입은 탐지 회차의 스냅샷 타입으로 계산된다(schemas/intake.py 계약 원칙). 후보 파라미터에는
    출발 타입이 남지 않으므로 Incident 에 고정된 ASSET 근거(DetectionAssetSnapshot)에서 읽는다. 근거가
    없거나 대상이 다르거나 타입이 비어 있으면 None. 대조하지 않는다.
    """
    for evidence in incidents_repo.list_evidence(db, execution.incident_id):
        if evidence.evidence_type is not EvidenceType.ASSET:
            continue
        asset = (evidence.content or {}).get("asset") or {}
        if asset.get("arn") != execution.target_arn:
            continue
        found = (asset.get("spec") or {}).get("instance_type")
        if isinstance(found, str) and found.strip():
            return found
    return None


def _step_recorder(db: Session, execution_id: str):
    """executor가 넘기는 단계를 그 자리에서 저장하고 commit한다.

    단계마다 commit하는 이유는 프로세스가 중간에 사라져도 "어디까지 갔는가"가
    남아야 하기 때문이다 — 남지 않으면 회수(dispatcher.py)가 이미 바뀐 자산을
    바뀌지 않은 것으로 본다.

    첫 IN_PROGRESS 단계는 그 저장 트랜잭션 안에서 정지 관문(refuse_start_if_tenant_suspended)을
    먼저 지난다 — runner 진입과 첫 AWS 변경 사이(백업 캡처 동안)에 commit 된 정지가 여기서 보인다.
    관문이 던지면 단계는 남지 않고 실행은 단계 0건 그대로라 dispatcher 가 FAILED 로 확정한다.
    """
    started = False

    def record(step: ExecutionStepResult) -> None:
        nonlocal started
        if step.status is ExecutionStepStatus.IN_PROGRESS:
            if not started:
                execution = executions_repo.get_execution(db, execution_id)
                refuse_start_if_tenant_suspended(
                    db, tenant_id=execution.tenant_id, trigger_source=execution.trigger_source,
                    lock=True,
                )
                started = True
            executions_repo.add_step(db, step, execution_id=execution_id)
        elif not executions_repo.update_step_result(
            db, step, execution_id=execution_id
        ):
            # AWS 호출 직전에 같은 sequence의 IN_PROGRESS 행이 반드시 먼저 저장된다.
            # 없다면 기록 순서가 깨진 것이므로 조용히 넘기지 않는다.
            logger.warning(
                "execution_step_missing",
                extra={"execution_id": execution_id, "sequence": step.sequence},
            )
        db.commit()

    return record


def _rightsizing_target_type(
    db: Session, execution: models.ActionExecution
) -> str | None:
    """조치가 적용할 인스턴스 타입.

    Guardrail PASS의 불변 실행 명령(validated_command)이 채워지면 그것이 원천이다.
    아직 배선되지 않은 동안에는 후보의 typed 파라미터에서 읽는다 — 계약 검증을
    거쳐 읽으므로(#154) 옛 계약으로 저장된 행이 실행으로 새지 않는다.
    """
    command = execution.validated_command or {}
    from_command = command.get("target_instance_type")
    if isinstance(from_command, str) and from_command.strip():
        return from_command

    if execution.candidate_id is None:
        return None
    candidate = incidents_repo.get_candidate(db, execution.candidate_id)
    if candidate is None:
        return None
    try:
        data = mappers.to_candidate_data(candidate)
    except ValidationError:
        logger.warning(
            "candidate_contract_invalid",
            extra={
                "candidate_id": candidate.candidate_id,
                "runbook_id": candidate.runbook_id.value,
            },
        )
        return None
    return getattr(data.parameters, "target_instance_type", None)


def _run_failed(
    reason_code: PrecheckReasonCode,
    error_summary: str,
    steps: tuple[ExecutionStepResult, ...] = (),
) -> ExecutionRunOutcome:
    """실패 결과 1건. 상태는 기록하지 않는다 — 확정은 dispatcher.py 몫이다."""
    return ExecutionRunOutcome(
        succeeded=False,
        reason_code=reason_code,
        error_summary=error_summary[:1024],
        steps=steps,
    )


def run_rightsizing_execution(db: Session, execution_id: str) -> ExecutionRunOutcome:
    """`RUNBOOK_EC2_RIGHTSIZING` 실행 — 백업 확보 → 정지·타입 변경·기동 → 결과 반환.

    순서가 계약이다. **스펙 JSON 백업이 commit된 뒤에만 AWS 변경이 시작된다**
    (store_instance_spec_backup) — 변경과 백업 사이에서 프로세스가 죽으면 되돌릴
    값이 어디에도 남지 않는다(ADR-0004 롤백 공통 정책 ③). 백업에 실패하면 조치를
    시작하지 않고 실패 결과로 돌아간다.

    실행 실패는 ApiError로 던지지 않는다. 예약 이후의 실패는 HTTP 오류가 아니라
    Execution 상태로 전달하는 것이 공개 계약이다(schemas/api/errors.py) —
    store_instance_spec_backup이 실패를 판정으로 돌려주는 것과 같은 이유다.

    **종료 상태도 Incident 전이도 여기서 하지 않는다.** 실행 행은 IN_PROGRESS로
    남기고 확정은 dispatcher.py가 close_execution으로 둘을 **한 트랜잭션에서**
    처리한다. 실행만 먼저 종료 상태로 옮기면 "Incident는
    ACTION_IN_PROGRESS인데 진행 중인 실행이 없는" 조합이 생기는데, 상세 응답 계약
    (api/incidents.py)이 그 조합을 거절하므로 상세 조회가 500이 된다.

    최종 상태를 아는 자리가 여기가 아니기도 하다 — 기동 요청 접수는 성공의 경계가
    아니고, 2/2 Status Check 결과가 SUCCESS와 ROLLBACK_INITIATED를 가른다
    (services/aws/rollback.py).
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_EC2_RIGHTSIZING:
        # 배선 오류다 — 런북마다 단계와 백업 종류가 다르다
        raise ValueError(f"RIGHTSIZING 실행이 아닙니다: {execution.runbook_id.value}")
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        # 끝난 실행을 다시 돌리면 백업 없는 두 번째 변경이 된다. 동시 접수를 막는
        # 선점(lock_execution)은 호출부(dispatcher.py) 몫이라 여기서는 상태만 본다.
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    target_arn = execution.target_arn
    target_instance_type = _rightsizing_target_type(db, execution)
    if target_instance_type is None:
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            "실행 파라미터에서 target_instance_type을 찾지 못했습니다",
        )

    stored = store_instance_spec_backup(db, execution_id)
    if not stored.stored:
        return _run_failed(
            stored.reason_code, f"스펙 JSON 백업 실패: {stored.detail or ''}".strip()
        )

    # 승인을 기다리는 사이 누가 타입을 바꿨으면 목표 타입은 지금의 인스턴스에 대한 계산이 아니다. 내린
    # 타입으로 부팅에 성공하면 자동 원복도 걸리지 않으므로 첫 AWS 변경 전에 멈춘다(T-10 · #595). 비교하는
    # 현재 타입은 방금 commit 한 백업의 값이다. 원복이 되돌릴 값과 같은 관측이라 따로 묻지 않는다.
    # 이미 결속된 백업을 다시 쓴 경우(stored.created=False)는 다르다. 백업 commit 뒤 첫 단계 전에 프로세스가
    # 죽어 디스패처가 단계 0건 실행을 다시 돌리는 경로라, 그 백업은 지난 관측이다. 그사이 타입이 바뀌었을 수
    # 있으므로 지금 타입을 다시 읽어 비교한다. 원복이 쓸 백업은 그대로 둔다. 단계 0건이면 아직 AWS를 바꾸지
    # 않았으므로(dispatcher.py 재실행 분기의 executor 계약) 그 백업이 여전히 조치 직전 값이다.
    detected = _detection_instance_type(db, execution)
    if detected is not None:
        if stored.created:
            current = InstanceSpecBackup.model_validate(stored.record.payload or {}).instance_type
        else:
            target = parse_arn(target_arn)
            observed = backup.capture_instance_spec(target.resource_id, target.region)
            if not observed.captured:
                return _run_failed(
                    observed.reason_code,
                    f"실행 직전 인스턴스 타입 조회 실패: {observed.detail or ''}".strip(),
                )
            current = InstanceSpecBackup.model_validate(observed.payload or {}).instance_type
        if current != detected:
            raise TargetChangedBeforeStart(
                f"실행 직전 인스턴스 타입 {current}이 탐지 당시 타입 {detected}과 다릅니다"
            )

    outcome = executor.execute_rightsizing(
        target_arn,
        target_instance_type=target_instance_type,
        record_step=_step_recorder(db, execution_id),
    )
    if not outcome.succeeded:
        return _run_failed(outcome.reason_code, outcome.error_summary, outcome.steps)
    return ExecutionRunOutcome(succeeded=True, steps=outcome.steps)


def _nacl_add_deny_params(
    db: Session, execution: models.ActionExecution
) -> NaclAddDenyParameters | None:
    """조치가 넣을 deny 규칙의 실행 파라미터."""
    return _nacl_execution_params(db, execution, NaclAddDenyParameters)


def _nacl_restore_params(
    db: Session, execution: models.ActionExecution
) -> NaclRestoreParameters | None:
    """해제할 규칙 슬롯의 실행 파라미터 — 지울 값이 아니라 **백업을 찾는 좌표**다.

    지울 규칙의 fingerprint는 여기 없다. 그것은 백업 레코드에서만 온다(ADR-0008 §5 —
    NaclRestoreParameters에 싣지 않는 이유).
    """
    return _nacl_execution_params(db, execution, NaclRestoreParameters)


def _nacl_execution_params(db: Session, execution: models.ActionExecution, model):
    """NACL 2종의 실행 파라미터. 계약 모델을 거쳐서만 돌려준다."""
    return _execution_params(db, execution, model, resource_type="network-acl")


def _execution_params(
    db: Session, execution: models.ActionExecution, model, *, resource_type: str
):
    """실행 파라미터. 계약 모델을 거쳐서만 돌려준다(NACL 2종·EC2_ISOLATE).

    Guardrail PASS의 불변 실행 명령(validated_command)이 채워지면 그것이 원천이다.
    아직 배선되지 않은 동안에는 후보의 typed 파라미터를 **④가 쓴 것과 같은 변환**
    (build_precheck_parameters)으로 실행 파라미터로 옮긴다 — 변환이 갈리면 판정한
    규칙과 실행하는 규칙이 달라진다. _rightsizing_target_type과 같은 자리다.
    """
    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != resource_type:
        return None

    stored = (execution.validated_command or {}).get("parameters")
    if isinstance(stored, dict):
        try:
            return model.model_validate(stored)
        except ValidationError:
            # 옛 계약으로 저장된 명령이 실행으로 새지 않게 한다
            logger.warning(
                "execution_command_contract_invalid",
                extra={
                    "execution_id": execution.execution_id,
                    "runbook_id": execution.runbook_id.value,
                },
            )
            return None

    if execution.candidate_id is None:
        return None
    candidate = incidents_repo.get_candidate(db, execution.candidate_id)
    if candidate is None:
        return None
    try:
        data = mappers.to_candidate_data(candidate)
        # 조회로 채우는 값은 ④ 경로(_candidate_precheck)와 **같은 함수**로 얻는다 — 판정한
        # 값과 실행하는 값이 갈리지 않게 한다. EC2_ISOLATE 하나가 해당한다.
        lookups: dict = {}
        if data.runbook_id is RunbookId.RUNBOOK_EC2_ISOLATE:
            isolation = resolve_isolation_parameters(db, execution.target_arn)
            if not isolation.resolved:
                logger.warning(
                    "isolation_parameters_unresolved",
                    extra={
                        "execution_id": execution.execution_id,
                        "reason_code": isolation.reason_code.value,
                        "detail": isolation.detail,
                    },
                )
                return None
            lookups = isolation.as_lookups()
        built = build_precheck_parameters(
            data.runbook_id,
            data.parameters,
            resource_id=target.resource_id,
            evidence_ids=data.evidence_ids,
            **lookups,
        )
    except (ValidationError, ValueError):
        logger.warning(
            "candidate_contract_invalid",
            extra={
                "candidate_id": candidate.candidate_id,
                "runbook_id": candidate.runbook_id.value,
            },
        )
        return None
    # 후보의 런북이 실행의 런북과 다르면 다른 조치의 값이다 — 접수가 막는 조합이지만
    # 여기까지 오면 엉뚱한 규칙을 건드리므로 값을 돌려주지 않는다
    return built if isinstance(built, model) else None


def run_nacl_add_deny_execution(db: Session, execution_id: str) -> ExecutionRunOutcome:
    """`RUNBOOK_NACL_ADD_DENY` 실행 — 백업 확보 → deny 규칙 삽입 → 결과 반환. (Issue #297)

    순서가 계약이다. **규칙 index 백업이 commit된 뒤에만 AWS 변경이 시작된다**
    (store_nacl_rule_index_backup) — 규칙을 넣고 프로세스가 죽으면 그것이 우리가 넣은
    것인지 말해 줄 근거가 남지 않아 되돌릴 수 없다(ADR-0004 롤백 공통 정책 ③).

    RIGHTSIZING과 다른 점은 **성공의 경계가 실행 안에 있다**는 것이다. 규칙 삽입은
    원자적이고 뒤따르는 판정 축(2/2 Status Check 같은 것)이 없으므로, dispatcher가
    반환값을 받아 그 자리에서 SUCCESS로 확정한다(_AWAIT_JUDGEMENT_ON_SUCCESS에 넣지
    않는 이유다). 여기로 판정이 돌아오는 것은 실행 도중 끊긴 경우뿐이며 그때는
    judge_nacl_add_deny가 실자산을 본다.

    종료 상태도 Incident 전이도 여기서 하지 않는다 — run_rightsizing_execution과 같은
    이유이며, 확정은 dispatcher.py의 close_execution 하나가 한다.
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_NACL_ADD_DENY:
        # 배선 오류다 — 런북마다 단계와 백업 종류가 다르다
        raise ValueError(f"NACL_ADD_DENY 실행이 아닙니다: {execution.runbook_id.value}")
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        # 끝난 실행을 다시 돌리면 백업 없는 두 번째 변경이 된다. 선점(lock_execution)은
        # 호출부(dispatcher.py) 몫이라 여기서는 상태만 본다.
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    params = _nacl_add_deny_params(db, execution)
    if params is None:
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            "실행 파라미터에서 NACL deny 규칙 값을 찾지 못했습니다",
        )

    stored = store_nacl_rule_index_backup(db, execution_id, params)
    if not stored.stored:
        return _run_failed(
            stored.reason_code,
            f"NACL 규칙 index 백업 실패: {stored.detail or ''}".strip(),
        )

    outcome = executor.execute_nacl_add_deny(
        execution.target_arn,
        rule_number=params.rule_number,
        cidr_block=params.cidr_block,
        protocol=params.protocol,
        record_step=_step_recorder(db, execution_id),
    )
    if not outcome.succeeded:
        return _run_failed(outcome.reason_code, outcome.error_summary, outcome.steps)
    return ExecutionRunOutcome(succeeded=True, steps=outcome.steps)


def _usable_nacl_backup(
    record: models.BackupRecord | None,
    execution: models.ActionExecution,
    params: NaclRestoreParameters,
) -> str | None:
    """이 레코드로 이 슬롯을 해제해도 되는가. 안 되면 사유, 되면 None.

    새로 찾은 레코드는 조회 조건이 이미 걸렀지만, 이전 시도가 결속해 둔 레코드는 조회를
    거치지 않는다 — 두 경로가 같은 관문을 지나게 여기서 한 번에 본다.
    """
    if record is None:
        return "결속된 백업 레코드를 찾을 수 없습니다"
    if record.backup_type != executor.BACKUP_NACL_RULE_INDEX:
        return "백업 레코드 종류 불일치"
    if record.target_arn != execution.target_arn:
        return "백업 레코드가 다른 자원을 가리킴"
    backup = executor.nacl_rule_backup(record.payload)
    if backup is None:
        return "백업 payload에 규칙 fingerprint가 없습니다"
    if (backup.rule_number, backup.egress) != (params.rule_number, params.egress):
        return "백업 레코드가 다른 규칙 슬롯을 가리킴"
    return None


def load_nacl_restore_backup(
    db: Session, execution_id: str, params: NaclRestoreParameters
) -> BackupOutcome:
    """NACL_RESTORE가 지울 규칙의 근거 — 백업 조회 → 실행 결속 → commit. (Issue #298)

    backup_record_id를 파라미터로 받지 않는 유일한 원복 경로라, 대상·종류·rule index로
    레코드를 찾는다(_latest_backup_record — 가드레일 ④와 같은 규칙).

    **찾은 레코드를 첫 AWS 변경 이전에 자기 행에 결속하고 커밋한다**(ADR-0008 §4 보강).
    그래야 어느 레코드를 근거로 지웠는지가 기록에 남고, 그 결속이 다음 조회에서 "이미 쓰인
    레코드"를 가리는 표시가 된다(executions_repo.latest_backup_for_target의 consumed_by).
    이미 결속돼 있으면 그것을 쓴다 — 재실행은 처음부터이되 근거는 재사용한다(ADR-0008 §7).

    **백업이 없으면 해제를 시작하지 않는다**(ADR-0008 §1 ④). 현물 조회로 "아마 이 규칙"을
    추정해 지우지 않는다 — 우리가 넣었다는 근거가 없는 규칙은 지울 권한도 없다.
    """
    execution = executions_repo.lock_execution(db, execution_id)
    if execution is None:
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND,
            "실행 레코드를 찾을 수 없습니다",
        )
    if execution.runbook_id is not RunbookId.RUNBOOK_NACL_RESTORE:
        # 배선 오류다 — 대상 기준으로 백업을 찾아 결속하는 런북은 NACL_RESTORE 하나뿐이다
        raise ValueError(
            f"NACL 해제 백업 대상 런북이 아닙니다: {execution.runbook_id.value}"
        )

    if execution.backup_record_id is not None:
        record = executions_repo.get_backup_record(db, execution.backup_record_id)
        problem = _usable_nacl_backup(record, execution, params)
        if problem is not None:
            return _backup_failed(PrecheckReasonCode.PRECHECK_PARAM_INVALID, problem)
        # 쓴 것은 없지만 선점 잠금을 놓는다 — 뒤이은 슬롯 대조가 AWS를 부른다
        db.commit()
        return BackupOutcome(record=record)

    record = _latest_backup_record(
        db,
        execution.target_arn,
        executor.BACKUP_NACL_RULE_INDEX,
        {"rule_number": params.rule_number, "egress": params.egress},
    )
    if record is None:
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND,
            f"해제할 차단의 백업 레코드가 없습니다(rule {params.rule_number})",
        )
    problem = _usable_nacl_backup(record, execution, params)
    if problem is not None:
        # 결속하지 않는다 — 쓸 수 없는 레코드를 근거로 박으면 다음 시도도 그것을 재사용한다
        return _backup_failed(PrecheckReasonCode.PRECHECK_PARAM_INVALID, problem)
    if not executions_repo.bind_backup_record(
        db, execution.execution_id, record.backup_record_id
    ):
        db.rollback()
        return _backup_failed(
            PrecheckReasonCode.PRECHECK_INVALID_STATE, "백업 레코드 결속 실패"
        )

    db.commit()
    return BackupOutcome(record=record)


def run_nacl_restore_execution(db: Session, execution_id: str) -> ExecutionRunOutcome:
    """`RUNBOOK_NACL_RESTORE` 실행 — 백업 조회·결속 → 슬롯 대조 → 규칙 삭제. (Issue #298)

    순서가 계약이다. **근거 백업이 자기 행에 결속·커밋된 뒤에만 AWS 변경이 시작된다**
    (load_nacl_restore_backup, ADR-0008 §4). 지울 규칙은 그 백업의 fingerprint로만
    특정하고, 삭제 직전 현물과 다시 대조한다(executor.execute_nacl_restore) — 가드레일 ④는
    후보 생성 시점에 1회 돌았고 관제자 승인까지 시간이 있다.

    **성공의 경계가 실행 안에 있다** — NACL_ADD_DENY와 같다. 삭제는 원자적이고 뒤따르는
    판정 축이 없으므로 dispatcher가 반환값으로 그 자리에서 확정한다. 판정
    (judge_nacl_restore)으로 오는 것은 실행 도중 끊긴 경우뿐이다.

    롤백 3종이 아니라 주 조치다(ADR-0004 · SSOT §Action Whitelist) — 원본 실행을 가리키지
    않고, 접수 근거는 EXECUTABLE 후보다. 그래서 가드레일도 실행 직전이 아니라 후보 생성
    시점에 1회 돌았다(파일 헤더).

    종료 상태도 Incident 전이도 여기서 하지 않는다 — 확정은 close_execution 하나가 한다.
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_NACL_RESTORE:
        raise ValueError(f"NACL_RESTORE 실행이 아닙니다: {execution.runbook_id.value}")
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    params = _nacl_restore_params(db, execution)
    if params is None:
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            "실행 파라미터에서 해제할 NACL 규칙 슬롯을 찾지 못했습니다",
        )

    loaded = load_nacl_restore_backup(db, execution_id, params)
    if not loaded.stored:
        return _run_failed(
            loaded.reason_code, f"해제 근거 없음: {loaded.detail or ''}".strip()
        )

    outcome = executor.execute_nacl_restore(
        execution.target_arn,
        # _usable_nacl_backup이 같은 모델로 이미 확인한 payload다
        backup=executor.nacl_rule_backup(loaded.record.payload),
        record_step=_step_recorder(db, execution_id),
    )
    if outcome.deferred:
        return ExecutionRunOutcome(
            succeeded=False,
            reason_code=outcome.reason_code,
            error_summary=outcome.error_summary,
            deferred=True,
        )
    if not outcome.succeeded:
        return _run_failed(outcome.reason_code, outcome.error_summary, outcome.steps)
    return ExecutionRunOutcome(succeeded=True, steps=outcome.steps)


def run_ebs_delete_unattached_execution(
    db: Session, execution_id: str
) -> ExecutionRunOutcome:
    """`RUNBOOK_EBS_DELETE_UNATTACHED` 실행 — 상태 재확인·스냅숏·삭제. (Issue #369)

    **백업 레코드를 쓰지 않는 유일한 주 조치다.** BackupType 4종에 EBS가 없고
    (ADR-0008 §5) 등록 롤백도 없어, 되돌릴 근거는 DB가 아니라 **AWS 스냅숏**이다.
    그래서 다른 런북이 백업 commit으로 여는 자리를 이 함수는 갖지 않는다 — 지켜야 할
    순서는 전부 executor 안에 있다(스냅숏 완료 전에는 삭제 호출을 내보내지 않는다).

    대상 볼륨은 **실행의 target_arn 하나로 정한다.** 후보의 `volume_id` 파라미터를 다시
    읽지 않는 이유는 가드레일 ③(ARN 일치)이 둘을 이미 문자열 완전일치로 대조했기
    때문이며, 여기서 다시 읽으면 대조를 통과한 값과 실행하는 값이 갈릴 자리를 새로
    만든다. execute_rightsizing이 인스턴스 ID를 ARN에서 얻는 것과 같은 결이다.

    종료 상태도 Incident 전이도 여기서 하지 않는다 — 확정은 dispatcher.py의
    close_execution 하나가 한다.
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_EBS_DELETE_UNATTACHED:
        # 배선 오류다 — 런북마다 단계와 되돌릴 근거가 다르다
        raise ValueError(
            f"EBS_DELETE_UNATTACHED 실행이 아닙니다: {execution.runbook_id.value}"
        )
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        # 끝난 실행을 다시 돌리면 이미 지운 볼륨에 두 번째 삭제가 나간다. 선점은
        # 호출부(dispatcher.py) 몫이라 여기서는 상태만 본다.
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    outcome = executor.execute_ebs_delete_unattached(
        execution.target_arn,
        record_step=_step_recorder(db, execution_id),
    )
    if outcome.deferred:
        return ExecutionRunOutcome(
            succeeded=False,
            reason_code=outcome.reason_code,
            error_summary=outcome.error_summary,
            deferred=True,
        )
    if not outcome.succeeded:
        return _run_failed(outcome.reason_code, outcome.error_summary, outcome.steps)
    return ExecutionRunOutcome(succeeded=True, steps=outcome.steps)


def run_sg_delete_isolated_execution(
    db: Session, execution_id: str
) -> ExecutionRunOutcome:
    """`RUNBOOK_SG_DELETE_ISOLATED` 실행 — 백업 확보 → SG 삭제 → 결과 반환. (Issue #368)

    순서가 계약이다. **전체 규칙 백업이 commit된 뒤에만 AWS 삭제가 시작된다**
    (store_sg_full_rules_backup) — 지우고 나면 그 SG의 이름도 설명도 규칙도 AWS에 다시
    물을 수 없어, 백업 없이 지운 SG는 되돌릴 수 없는 변경이 된다(ADR-0004 롤백 공통
    정책 ③). 백업에 실패하면 삭제를 시작하지 않고 실패 결과로 돌아간다.

    **대상 SG가 이미 없으면 여기서 실패로 끝난다** — 백업 캡처가 조회에 실패해
    `PRECHECK_TARGET_NOT_FOUND`로 돌아오기 때문이다. EBS 삭제가 같은 상황을 성공으로
    보는 것과 다른데(execute_ebs_delete_unattached), 그 차이는 **등록 롤백의 유무**다.
    여기서 성공이라 적으면 백업 없는 SUCCESS가 남고, 그 실행은 관제자 복구 목록에
    `SG_RECREATE`를 여는데(EXECUTION_RECOVERABLE_STATUSES) 되살릴 근거가 없어 그 원복은
    반드시 실패한다 — 누를 수 있지만 반드시 실패하는 버튼을 세우지 않는다.

    성공의 경계가 실행 안에 있다 — NACL 2종·EBS 삭제와 같다. 삭제는 원자적이고 뒤따르는
    판정 축이 없으므로 dispatcher가 반환값으로 그 자리에서 확정한다. 판정
    (judge_sg_delete_isolated)으로 오는 것은 실행 도중 끊긴 경우뿐이다.

    종료 상태도 Incident 전이도 여기서 하지 않는다 — 확정은 close_execution 하나가 한다.
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_SG_DELETE_ISOLATED:
        # 배선 오류다 — 런북마다 단계와 백업 종류가 다르다
        raise ValueError(
            f"SG_DELETE_ISOLATED 실행이 아닙니다: {execution.runbook_id.value}"
        )
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        # 끝난 실행을 다시 돌리면 백업 없는 두 번째 변경이 된다. 선점은 호출부
        # (dispatcher.py) 몫이라 여기서는 상태만 본다.
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    stored = store_sg_full_rules_backup(db, execution_id)
    if not stored.stored:
        return _run_failed(
            stored.reason_code,
            f"SG 전체 규칙 백업 실패: {stored.detail or ''}".strip(),
        )

    outcome = executor.execute_sg_delete_isolated(
        execution.target_arn,
        record_step=_step_recorder(db, execution_id),
    )
    if not outcome.succeeded:
        return _run_failed(outcome.reason_code, outcome.error_summary, outcome.steps)
    return ExecutionRunOutcome(succeeded=True, steps=outcome.steps)


@dataclass(frozen=True)
class IsolationParameters:
    """resolve_isolation_parameters의 결과 — 두 값이 모두 있거나, 거절 사유가 있다."""

    target_group_arn: str | None = None
    isolation_group_id: str | None = None
    reason_code: PrecheckReasonCode | None = None
    detail: str | None = None

    def __post_init__(self) -> None:
        values = (self.target_group_arn, self.isolation_group_id)
        if self.reason_code is None:
            if not all(values) or self.detail is not None:
                raise ValueError("성공 결과에는 두 값이 모두 있고 사유가 없어야 합니다")
        elif any(values) or not self.detail:
            raise ValueError("거절 결과에는 값 없이 사유 코드와 사유만 둡니다")

    @property
    def resolved(self) -> bool:
        return self.reason_code is None

    def as_lookups(self) -> dict[str, str]:
        """build_precheck_parameters의 조회 키워드로 — RIGHTSIZING의 current_instance_type 자리."""
        if not self.resolved:
            raise ValueError(
                "정해지지 않은 격리 파라미터를 실행 파라미터로 옮길 수 없습니다"
            )
        return {
            "target_group_arn": self.target_group_arn,
            "isolation_group_id": self.isolation_group_id,
        }


def _isolation_unresolved(code: PrecheckReasonCode, detail: str) -> IsolationParameters:
    return IsolationParameters(reason_code=code, detail=detail)


def resolve_isolation_parameters(db: Session, target_arn: str) -> IsolationParameters:
    """`EC2_ISOLATE`의 시스템 공급 값 2개를 **수집기가 적재한 자산 DB**에서 찾는다.

    입력: 격리 대상 인스턴스 ARN(`target_arn`)과 DB 세션. **AWS를 부르지 않고 쓰지도
    않는다** — 읽기만 하며 commit·rollback도 하지 않으므로 트랜잭션 처분은 호출부 몫이다.
    출력: `IsolationParameters` — 성공이면 `target_group_arn`·`isolation_group_id`가 둘 다
    있고 `as_lookups()`가 build_precheck_parameters의 키워드가 된다. 실패면 값 없이
    `reason_code`(PrecheckReasonCode)·`detail`(사람이 읽는 한 줄)만 있다. 예외를 던지지 않는다.

    두 값은 AI가 정하지 않는다(`Ec2IsolateCandidateParameters`가 빈 이유). 가드레일 ④
    경로(_candidate_precheck — 미리 조회해 넘긴다)와 실행 폴백(_execution_params)이 이
    함수 하나를 써서 "④가 판정한 값 = 실행하는 값"을 지킨다. 선차단·자동 격리 발동 경로도
    이 함수를 부르면 같은 값을 얻는다.

      - `target_group_arn`: 대상 EC2 자산의 관계 `REGISTERED_IN`(EC2 → ALB TG). 소멸 표시된
        TG 자산을 가리키는 관계는 세지 않는다.
      - `isolation_group_id`: 대상 EC2와 **같은 계정·리전·VPC**의 SG 자산 중 자리 태그
        `vigilantis:role=isolation`(schemas.asset_roles — rule_engine._is_isolation_sg와 같은
        정확일치 판정)이고 소멸 표시가 없는 것.

    **짐작하지 않는 것.** 둘 다 **정확히 1개일 때만** 채운다. 0개면
    `PRECHECK_TARGET_NOT_FOUND`, 2개 이상이면 어느 것인지 고를 근거가 없으므로
    `PRECHECK_PARAM_INVALID`(실행 파라미터를 하나로 조립할 수 없다 — _precheck_param_invalid와
    같은 분류)다. 이름(`*-isolation`)·규칙 수·첫 번째 행으로 고르지 않는다. 대상 EC2 자산이
    없거나 소멸 표시면 `PRECHECK_TARGET_NOT_FOUND`, VPC를 모르면 `PRECHECK_PARAM_INVALID`다.

    DB는 수집 시점의 관측이다 — 지금도 등록돼 있는지·SG가 있는지는 가드레일 ④
    (`_precheck_isolate`)와 백업 캡처가 AWS에서 다시 확인한다.
    """
    target = parse_arn(target_arn)
    if target is None or target.resource_type != "instance":
        return _isolation_unresolved(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            f"인스턴스 ARN이 아닙니다: {target_arn}",
        )
    asset = assets_repo.get_asset_by_arn(db, target_arn)
    if (
        asset is None
        or asset.absent_since is not None
        or asset.asset_type is not AssetType.EC2
    ):
        return _isolation_unresolved(
            PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND,
            f"격리 대상 EC2가 수집된 자산에 없습니다: {target.resource_id}",
        )

    target_groups: set[str] = set()
    for relation in assets_repo.list_relationships_by_source(db, asset.asset_id):
        if relation.relation_type is not RelationType.REGISTERED_IN:
            continue
        group_asset = assets_repo.get_asset_by_arn(db, relation.target_arn)
        if group_asset is not None and group_asset.absent_since is not None:
            continue
        target_groups.add(relation.target_arn)
    if not target_groups:
        return _isolation_unresolved(
            PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND,
            "대상 EC2가 등록된 Target Group(REGISTERED_IN)이 없습니다",
        )
    if len(target_groups) > 1:
        return _isolation_unresolved(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            f"대상 EC2가 Target Group {len(target_groups)}개에 등록돼 있어 하나로 정할 수 없습니다",
        )

    vpc_id = (asset.spec or {}).get("vpc_id")
    if not isinstance(vpc_id, str) or not vpc_id:
        return _isolation_unresolved(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            "대상 EC2의 VPC를 알 수 없어 격리 SG를 고를 수 없습니다",
        )
    isolation_groups = sorted(
        group.resource_id
        for group in assets_repo.list_assets(
            db, asset_type=AssetType.SG, regions=[asset.region]
        )
        if group.account_id == asset.account_id
        and (group.spec or {}).get("vpc_id") == vpc_id
        and ((group.spec or {}).get("tags") or {}).get(ROLE_TAG_KEY) == ROLE_ISOLATION
    )
    if not isolation_groups:
        return _isolation_unresolved(
            PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND,
            f"VPC {vpc_id}에 격리용 SG({ROLE_TAG_KEY}={ROLE_ISOLATION})가 없습니다",
        )
    if len(isolation_groups) > 1:
        return _isolation_unresolved(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            f"VPC {vpc_id}에 격리용 SG가 {len(isolation_groups)}개라 하나로 정할 수 없습니다",
        )
    return IsolationParameters(
        target_group_arn=next(iter(target_groups)),
        isolation_group_id=isolation_groups[0],
    )


def _ec2_isolate_params(
    db: Session, execution: models.ActionExecution
) -> Ec2IsolateParameters | None:
    """격리의 실행 파라미터 — 격리 SG(`isolation_group_id`)와 등록을 뺄 TG.

    두 값은 AI가 정하지 않는다(`Ec2IsolateCandidateParameters`가 비어 있는 이유). 원천은
    Guardrail PASS의 불변 실행 명령(validated_command)이고, 없으면 후보에서 옮기되 두 값은
    가드레일 ④와 같은 resolve_isolation_parameters로 자산 DB에서 찾는다(_execution_params).
    정확히 하나로 정해지지 않으면 짐작하지 않고 None으로 돌려준다.
    """
    params = _execution_params(
        db, execution, Ec2IsolateParameters, resource_type="instance"
    )
    if params is None:
        return None
    target = parse_arn(execution.target_arn)
    if target is None or params.instance_id != target.resource_id:
        # 가드레일 ④가 이미 대조했다(_validate_scope) — 여기 오면 다른 자원의 명령이다
        logger.warning(
            "execution_command_scope_mismatch",
            extra={"execution_id": execution.execution_id},
        )
        return None
    return params


def run_ec2_isolate_execution(db: Session, execution_id: str) -> ExecutionRunOutcome:
    """`RUNBOOK_EC2_ISOLATE` 실행 — 백업 확보 → TG 등록 해제 → ENI SG 격리. (§2-1 B2)

    순서가 계약이다. **SG/TG 매핑 백업이 commit된 뒤에만 AWS 변경이 시작된다**
    (store_sg_and_tg_mapping_backup) — 백업 캡처가 실패하면 조치를 시작하지 않는다
    (ADR-0008 §1 ①). 격리 대상(ENI 목록·등록 포트)은 그 백업에서 읽는다
    (executor.execute_ec2_isolate).

    성공 반환은 변경 API 호출 성공이다. 자동 발동과 관제자 승인 모두 dispatcher가
    judge_ec2_isolate로 상태를 다시 확인한 뒤 SUCCESS로 확정한다. 실행 중단·부분 실패도
    현물 판정으로 간다 — 짝 EC2_UNISOLATE가 HUMAN_ONLY라 자동 해제하지 않는다.

    발동 경로(`PRE_MITIGATION_0_5S`·`TIMEOUT_ISOLATION_1M`·관제자 승인)는 이 함수가
    가르지 않는다 — 실행 행의 trigger_source가 담고, 실행 절차는 셋 모두 같다.

    **부분 격리의 한계 — MVP 처분, 상태 계약 보강은 Post-MVP(#435).** 자산이 일부만 바뀐
    채 끝난 격리는 judge_ec2_isolate가 FAILED + CRITICAL(백업 레코드 ID 포함)로 확정한다.
    FAILED는 관제자 복구 목록을 열지 않아 [원클릭 해제]가 서지 않으므로 복원은 수동이다.

    종료 상태도 Incident 전이도 여기서 하지 않는다 — 확정은 close_execution 하나가 한다.
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_EC2_ISOLATE:
        # 배선 오류다 — 런북마다 단계와 백업 종류가 다르다
        raise ValueError(f"EC2_ISOLATE 실행이 아닙니다: {execution.runbook_id.value}")
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        # 끝난 실행을 다시 돌리면 백업 없는 두 번째 변경이 된다
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    params = _ec2_isolate_params(db, execution)
    if params is None:
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            "실행 파라미터에서 격리 SG·Target Group을 찾지 못했습니다",
        )

    stored = store_sg_and_tg_mapping_backup(db, execution_id, params)
    if not stored.stored:
        return _run_failed(
            stored.reason_code,
            f"SG/TG 매핑 백업 실패: {stored.detail or ''}".strip(),
        )
    mapping = executor.sg_tg_mapping_backup(stored.record.payload)
    if mapping is None or mapping.target_group_arn != params.target_group_arn:
        # 재시도가 이전 시도의 결속 백업을 재사용한 경우에만 올 수 있다. 다른 TG를 가리키는
        # 백업으로 격리하면 해제가 엉뚱한 등록을 되살린다 — 시작하지 않는다
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            "결속된 백업이 SG/TG 매핑 계약을 벗어났거나 다른 Target Group을 가리킵니다",
        )

    target_arn = (
        execution.target_arn
    )  # 단계 commit 뒤 expire된 ORM 객체를 AWS 호출 중에 다시 읽지 않는다
    db.rollback()
    trace = current_trace()
    if trace is not None and trace.execution_id == execution_id:
        trace.mark("execution_started")
    outcome = executor.execute_ec2_isolate(
        target_arn,
        backup=mapping,
        isolation_group_id=params.isolation_group_id,
        record_step=_step_recorder(db, execution_id),
    )
    if not outcome.succeeded:
        return _run_failed(outcome.reason_code, outcome.error_summary, outcome.steps)
    # 보조 ASG scale-in 보호 — 격리(TG/ENI)가 끝난 **뒤에** best-effort로만 한다. 결과는 별도
    # 레코드(ScaleInProtectionResult)이고, 어떤 결과여도 아래 SUCCESS는 바뀌지 않는다.
    # 보호는 같은 인스턴스의 생존을 보장하지 않는다(진행 중인 scale-in·교체·수동 삭제는 못 막는다).
    _best_effort_protection(
        db,
        execution_id,
        lambda: executor.protect_scale_in(
            target_arn,
            mapping.scale_in_protection,
            record_intent=lambda intent: _store_protection_result(
                db, execution_id, intent
            ),
        ),
    )
    return ExecutionRunOutcome(succeeded=True, steps=outcome.steps)


# --- EC2 Auto Scaling 활성화 (Issue #446) ----------------------------------------
#
# 기존 EC2 → AMI(NoReboot) → 시작 템플릿 → ASG → CPU 50% 정책. 원본 인스턴스는 건드리지
# 않고, ALB·트래픽 전환·애플리케이션 준비 상태는 이 조치의 범위 밖이다.
#
# 보장을 셋으로 나눠 둔다.
#   - 의도: 불변 명령·후보의 파라미터(min/max). 접수 때 정해지고 바뀌지 않는다.
#   - 계획: 의도에서 executor가 준비한 AutoscalingExecutionPlan. 첫 AWS 변경 전에
#     action_executions.autoscaling_plan에 commit하고, 이후 재시도는 저장된 계획만 쓴다.
#     원본 인스턴스가 나중에 바뀌어도 계획을 다시 쓰지 않는다.
#   - 관측: judge가 읽은 현물 상태. 단계 5의 요약으로 남기며 의도로 되읽지 않는다.
# 실행 반환은 성공의 경계가 아니다 — 판정이 관측한 구성이 갖춰져야 SUCCESS다.


def _autoscaling_execution_params(
    db: Session, execution: models.ActionExecution
) -> Ec2EnableAutoscalingParameters | None:
    """EC2_ENABLE_AUTOSCALING의 실행 파라미터. 계약 모델과 대상·런북 정체를 거쳐서만 돌려준다.

    _nacl_execution_params와 같은 원천 순서(불변 명령 → 후보)지만 일반화하지 않는다.
    대상은 인스턴스 ARN이어야 하고 파라미터의 instance_id가 그 ARN의 자원과 같아야 한다.
    """
    if execution.runbook_id is not RunbookId.RUNBOOK_EC2_ENABLE_AUTOSCALING:
        return None
    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "instance":
        return None

    params: Ec2EnableAutoscalingParameters | None = None
    command = execution.validated_command
    if command is not None:
        # 저장된 불변 명령은 runbook_id·target_arn·parameters를 모두 가진 계약이다
        # (_candidate_command_payload). 어느 하나라도 어긋나거나 빠졌으면 다른 원천으로
        # 대신 읽지 않고 거절한다 — 후보 폴백은 명령이 아예 없을 때만이다.
        stored = command.get("parameters") if isinstance(command, dict) else None
        if (
            not isinstance(command, dict)
            or command.get("runbook_id") != execution.runbook_id.value
            or command.get("target_arn") != execution.target_arn
            or not isinstance(stored, dict)
        ):
            return None
        try:
            params = Ec2EnableAutoscalingParameters.model_validate(stored)
        except ValidationError:
            logger.warning(
                "execution_command_contract_invalid",
                extra={
                    "execution_id": execution.execution_id,
                    "runbook_id": execution.runbook_id.value,
                },
            )
            return None
    else:
        if execution.candidate_id is None:
            return None
        candidate = incidents_repo.get_candidate(db, execution.candidate_id)
        if candidate is None:
            return None
        try:
            data = mappers.to_candidate_data(candidate)
            built = build_precheck_parameters(
                data.runbook_id,
                data.parameters,
                resource_id=target.resource_id,
                evidence_ids=data.evidence_ids,
            )
        except (ValidationError, ValueError):
            logger.warning(
                "candidate_contract_invalid",
                extra={
                    "candidate_id": candidate.candidate_id,
                    "runbook_id": candidate.runbook_id.value,
                },
            )
            return None
        if (
            data.runbook_id is not execution.runbook_id
            or data.target_arn != execution.target_arn
            or not isinstance(built, Ec2EnableAutoscalingParameters)
        ):
            return None
        params = built

    if params.instance_id != target.resource_id:
        return None
    return params


def _plan_matches_intent(
    plan: AutoscalingExecutionPlan,
    *,
    execution_id: str,
    target_arn: str,
    params: Ec2EnableAutoscalingParameters,
) -> bool:
    return (
        plan.execution_id == execution_id
        and plan.target_arn == target_arn
        and plan.min_size == params.min_size
        and plan.max_size == params.max_size
    )


def _stored_plan(
    db: Session,
    execution_id: str,
    target_arn: str,
    params: Ec2EnableAutoscalingParameters,
) -> AutoscalingExecutionPlan | None:
    """저장된 계획 중 현재 불변 의도와 정확히 맞는 것. 없거나 어긋나면 None이 아니라 호출부가 구분한다."""
    stored = executions_repo.get_autoscaling_plan(db, execution_id)
    if stored is None:
        return None
    try:
        plan = AutoscalingExecutionPlan.model_validate(stored)
    except ValidationError:
        return None
    if not _plan_matches_intent(
        plan, execution_id=execution_id, target_arn=target_arn, params=params
    ):
        return None
    return plan


def run_ec2_enable_autoscaling_execution(
    db: Session, execution_id: str
) -> ExecutionRunOutcome:
    """`RUNBOOK_EC2_ENABLE_AUTOSCALING` 실행 — 계획 확보·commit → AWS 변경 → 결과 반환. (Issue #446)

    순서가 계약이다. **계획이 commit된 뒤에만 AWS 변경이 시작된다.** 읽기 전용 준비
    (prepare)도 AWS를 부르므로 그 앞에서 열린 트랜잭션을 commit해, DB 트랜잭션이 AWS 호출을
    가로지르지 않게 한다. 단계 기록은 호출 직전에 _step_recorder가 commit한다.

    저장된 계획이 있으면(단계 없이 재시도된 경우) **그것만** 쓴다. 현재 의도와 어긋나면
    덮어쓰지 않고 실패한다 — 의도를 조용히 바꾸지 않는다. 준비 단계의 조회 실패는
    자산을 만지지 않았으므로 보류(재시도 후 소진 시 기존 보류 처분)다.

    성공의 경계는 여기가 아니라 judge_ec2_enable_autoscaling의 관측이다. 종료 상태도
    Incident 전이도 여기서 하지 않는다 — 확정은 close_execution 하나가 한다.
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_EC2_ENABLE_AUTOSCALING:
        raise ValueError(
            f"EC2_ENABLE_AUTOSCALING 실행이 아닙니다: {execution.runbook_id.value}"
        )
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    target_arn = execution.target_arn
    params = _autoscaling_execution_params(db, execution)
    if params is None:
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            "실행 파라미터·대상·런북 정체를 확인하지 못했습니다",
        )
    persisted = executions_repo.get_autoscaling_plan(db, execution_id) is not None
    plan = _stored_plan(db, execution_id, target_arn, params) if persisted else None
    # 읽기 트랜잭션을 닫는다 — 이후 AWS 호출 동안 DB 트랜잭션·선점 잠금을 쥐지 않는다
    db.commit()

    if persisted:
        if plan is None:
            return _run_failed(
                PrecheckReasonCode.PRECHECK_PARAM_INVALID,
                "저장된 Auto Scaling 계획이 실행 의도와 다릅니다 — 덮어쓰지 않고 중단합니다",
            )
    else:
        plan, code, summary = executor.prepare_ec2_autoscaling_plan(
            target_arn,
            execution_id=execution_id,
            min_size=params.min_size,
            max_size=params.max_size,
        )
        if plan is None:
            code = code or PrecheckReasonCode.PRECHECK_PARAM_INVALID
            detail = f"Auto Scaling 계획 준비 실패: {summary or code.value}"[:1024]
            if is_retryable(code):
                return ExecutionRunOutcome(
                    succeeded=False,
                    reason_code=code,
                    error_summary=detail,
                    deferred=True,
                )
            return _run_failed(code, detail)
        if not _plan_matches_intent(
            plan, execution_id=execution_id, target_arn=target_arn, params=params
        ):
            return _run_failed(
                PrecheckReasonCode.PRECHECK_PARAM_INVALID,
                "준비된 Auto Scaling 계획이 실행 의도와 다릅니다",
            )
        if not executions_repo.bind_autoscaling_plan(
            db, execution_id, plan.model_dump(mode="json")
        ):
            # 다른 주체가 먼저 계획을 저장했다 — 내 계획으로 덮지 않고 저장된 것을 쓴다
            db.rollback()
            plan = _stored_plan(db, execution_id, target_arn, params)
            db.commit()
            if plan is None:
                return _run_failed(
                    PrecheckReasonCode.PRECHECK_PARAM_INVALID,
                    "저장된 Auto Scaling 계획이 실행 의도와 다릅니다 — 덮어쓰지 않고 중단합니다",
                )
        else:
            db.commit()

    outcome = executor.execute_ec2_enable_autoscaling(
        target_arn,
        plan=plan,
        record_step=_step_recorder(db, execution_id),
    )
    if outcome.deferred:
        return ExecutionRunOutcome(
            succeeded=False,
            reason_code=outcome.reason_code,
            error_summary=outcome.error_summary,
            deferred=True,
        )
    if not outcome.succeeded:
        return _run_failed(outcome.reason_code, outcome.error_summary, outcome.steps)
    return ExecutionRunOutcome(succeeded=True, steps=outcome.steps)


# 단계 5 — 판정이 남기는 읽기 전용 관측 요약. 1~4는 executor가 쓴다.
_AUTOSCALING_JUDGEMENT_SEQUENCE = 5
_AUTOSCALING_UNVERIFIED_NOTE = (
    "원본 인스턴스는 유지했고 애플리케이션 서비스 가능 여부는 검증하지 않았습니다"
)


# --- 2/2 Status Check 판정 (Issue #240) -----------------------------------------


@dataclass(frozen=True)
class ExecutionJudgement:
    """종료 판정 1건 — 확정할 목적 상태와 사유. **상태는 아직 DB에 없다.**

    "성공의 경계"는 런북마다 다르다. RIGHTSIZING은 2/2 Status Check가 가르고
    (judge_rightsizing_boot), REVERT_SIZE는 실자산 타입이 백업 값으로 돌아왔는지가
    가른다(judge_revert_size) — 그래서 이 타입은 판정의 종류가 아니라 **판정 결과의
    모양**만 정한다.

    run_rightsizing_execution이 ExecutionRunOutcome를 돌려주는 것과 같은 자리다.
    확정은 close_execution 하나가 하고, 언제 부를지는 dispatcher.py가 고른다.

    next_status가 None이면 **판정 보류**다 — 확정하지 않고 IN_PROGRESS로 남겨 재시도가
    다시 묻는다. AWS에 물어보지 못해 자산 상태를 본 적이 없는 경우이며, 그때
    ROLLBACK_INITIATED로 닫으면 검증기의 실패가 자산의 실패로 저장되어 자동 원복
    (#241)의 입력과 구분되지 않는다 (PR #244 리뷰).

    **보류 사유는 typed 코드(defer_code)로 저장된다**(record_verification_failure) —
    다시 물을지가 그 코드로 갈리고, 재시도를 소진한 뒤 관제자가 보는 사유도 그것이다.
    defer_reason은 사람이 읽는 한 줄이라 로그 몫이며 판정 근거로 읽지 않는다. 보류
    판정이 error_summary를 싣지 않는 것도 같은 이유다 (Issue #249).

    pending은 세 번째 모양이다 — **관측은 했는데 아직 결론이 없다**(Issue #434 1-3).
    기동 요청 뒤 2/2가 initializing인 구간이며, 보류와 달리 검증기가 실패한 것이 아니라
    기록을 남기지 않고 다음 주기가 다시 묻는다. 예산을 넘기면 판정 주체가 TIMED_OUT으로
    확정한다(rollback.timed_out).
    """

    next_status: ExecutionStatus | None = None
    error_summary: str | None = None
    verdict: rollback.StatusCheckVerdict | None = None
    defer_code: PrecheckReasonCode | None = None
    defer_reason: str | None = None
    pending: bool = False

    @property
    def deferred(self) -> bool:
        return self.next_status is None and not self.pending

    def __post_init__(self) -> None:
        if self.pending:
            if self.next_status is not None or self.error_summary is not None:
                raise ValueError("아직 결론이 없는 판정은 상태·사유를 싣지 않습니다")
            if self.defer_code is not None or self.defer_reason is not None:
                raise ValueError("아직 결론이 없는 판정은 보류가 아닙니다")
            return
        if self.deferred:
            if self.error_summary is not None:
                raise ValueError("보류 판정은 error_summary를 저장하지 않습니다")
            if self.defer_code is None or self.defer_reason is None:
                raise ValueError("보류 판정에는 사유 코드와 사유가 필요합니다")
            return
        if self.defer_code is not None or self.defer_reason is not None:
            raise ValueError("확정 판정에는 보류 사유를 두지 않습니다")
        if (self.next_status is ExecutionStatus.SUCCESS) != (
            self.error_summary is None
        ):
            raise ValueError("성공이 아닌 판정에만 error_summary를 채웁니다")


def _steps_changed_the_asset(steps: list[models.ExecutionStep]) -> bool:
    """단계 기록이 "자산이 만져졌을 수 있다"고 말하는가.

    IN_PROGRESS로 남은 단계는 AWS 호출 결과를 받지 못한 것이라 effect가 없다 —
    그 호출이 적용됐는지 알 수 없으므로 바뀌었을 수 있다는 쪽으로 센다.
    """
    return any(
        step.status is ExecutionStepStatus.IN_PROGRESS
        or step.effect in ASSET_MAY_HAVE_CHANGED_EFFECTS
        for step in steps
    )


def _boot_failure_summary(outcome: rollback.StatusCheckOutcome) -> str:
    """판정 사유 한 줄 — 분류를 앞에 둬 로그·DB에서 사유별로 모인다(보류 사유도 같은 꼴)."""
    code = (
        outcome.reason_code.value
        if outcome.reason_code is not None
        else outcome.verdict.value
    )
    return f"{code}: {outcome.summary}"[:1024]


def judge_rightsizing_boot(db: Session, execution_id: str) -> ExecutionJudgement:
    """AWS 변경이 시작된 RIGHTSIZING 실행 1건의 종료 판정. (Issue #240)

    **기동 요청 접수는 성공의 경계가 아니다.** 2/2 Status Check가 SUCCESS와
    ROLLBACK_INITIATED를 가르므로, 단계가 남은 채 IN_PROGRESS인 실행은 재실행이
    아니라 이 판정으로 온다(dispatcher.py 회수 규약).

    판정 순서가 계약이다.
      ① 끝나지 않은·실패한 단계가 있으면 부팅을 물을 필요가 없다 — 조치 자체가
         제 갈 데까지 가지 못했다. 자산이 바뀌었을 수 있으면 원복이 남고
         (ROLLBACK_INITIATED), 확실히 안 바뀌었으면 그냥 실패다(FAILED).
      ② 조치 직전 stopped였던 인스턴스는 기동하지 않는다(executor.execute_rightsizing
         ③단계 NOT_APPLIED). 켜지 않은 인스턴스에 2/2를 물으면 영원히 오지 않으므로
         타임아웃 뒤 멀쩡한 자산을 되돌리게 된다 — 그 전에 성공으로 확정한다.
      ③ 그 밖에는 지금 상태를 **한 번** 관측한다(rollback.probe_status_check) — 2/2면
         성공이고, 관측된 실패(정지·impaired)면 원복이 남는다. **아직 결론 전이면 예산으로
         가른다**(Issue #434 1-3): 기동 단계 시각부터 rollback.status_check_budget 안이면
         기록 없이 다음 주기가 다시 묻고(pending), 넘었으면 관측된 타임아웃이라 원복이
         남는다. 기다리지 않으므로 판정 1건이 디스패처 한 주기를 분 단위로 붙잡지 않는다.
         **AWS에 물어보지 못했으면 어느 쪽도 아니라 보류다**(next_status가 없는 판정) —
         검증기의 실패를 자산의 실패로 저장하면 자동 원복이 멀쩡한 인스턴스를 되돌린다
         (Issue #249). 보류 소진 뒤 처분은 record_verification_failure가 정한다.

    **종료 상태도 Incident 전이도 여기서 하지 않는다** — run_rightsizing_execution과
    같은 이유다(확정은 close_execution 한 트랜잭션).
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_EC2_RIGHTSIZING:
        # 배선 오류다 — 런북마다 성공의 경계가 다르다
        raise ValueError(f"RIGHTSIZING 실행이 아닙니다: {execution.runbook_id.value}")
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    steps = executions_repo.list_steps(db, execution_id)
    if not steps:
        # 단계가 없으면 자산이 아직 안 만져진 것이라 재실행 대상이다(dispatcher._claim).
        # 여기로 왔다면 회수 분기가 어긋난 것이므로 판정으로 삼키지 않는다
        raise ValueError(f"단계 기록이 없는 실행입니다: {execution_id}")

    unsettled = [
        step for step in steps if step.status is not ExecutionStepStatus.SUCCESS
    ]
    if unsettled:
        detail = (unsettled[-1].error_summary or "").strip() or (
            f"단계 {unsettled[-1].sequence}({unsettled[-1].step_type})가 끝나지 않았습니다"
        )
        if _steps_changed_the_asset(steps):
            return ExecutionJudgement(
                next_status=ExecutionStatus.ROLLBACK_INITIATED,
                error_summary=f"조치 미완(자산 변경됨): {detail}"[:1024],
            )
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=f"조치 미완(자산 변경 없음): {detail}"[:1024],
        )

    started = next(
        (
            step
            for step in reversed(steps)
            if step.step_type == executor.STEP_START_INSTANCE
        ),
        None,
    )
    if started is None:
        # 타입 변경까지 갔는데 기동 단계가 없다 — 자산은 바뀐 채 멈춰 있다
        return ExecutionJudgement(
            next_status=ExecutionStatus.ROLLBACK_INITIATED,
            error_summary="조치 미완: 기동 단계가 기록되지 않았습니다",
        )
    if started.effect is ExecutionEffect.NOT_APPLIED:
        return ExecutionJudgement(next_status=ExecutionStatus.SUCCESS)

    outcome = rollback.probe_status_check(execution.target_arn)
    if outcome.booted:
        return ExecutionJudgement(
            next_status=ExecutionStatus.SUCCESS, verdict=outcome.verdict
        )
    if outcome.probe_failed:
        # AWS에 물어보지 못해 결론이 없다 — 자산이 실패했다는 근거가 아니다.
        # 여기서 ROLLBACK_INITIATED로 닫으면 검증기의 실패가 자산의 실패로 저장되고,
        # 자동 원복(#241)이 멀쩡한 인스턴스를 되돌린다 (PR #244 리뷰 / Issue #249)
        return ExecutionJudgement(
            defer_code=outcome.reason_code,
            defer_reason=_boot_failure_summary(outcome),
            verdict=outcome.verdict,
        )
    if outcome.undecided:
        # 관측은 했는데 아직 2/2 전이다. 예산의 기준점은 기동 **요청** 시각(기동 단계
        # 기록)이다 — DB에 남아 있어 프로세스가 재시작돼도 예산이 처음부터 다시 돌지 않는다
        waited = datetime.now(UTC) - started.occurred_at
        if waited < rollback.status_check_budget():
            logger.info(
                "status_check_pending",
                extra={
                    "execution_id": execution_id,
                    "waited_seconds": int(waited.total_seconds()),
                    "summary": outcome.summary,
                },
            )
            return ExecutionJudgement(pending=True, verdict=outcome.verdict)
        outcome = rollback.timed_out(outcome, waited)
    return ExecutionJudgement(
        next_status=ExecutionStatus.ROLLBACK_INITIATED,
        error_summary=_boot_failure_summary(outcome),
        verdict=outcome.verdict,
    )


def judge_nacl_add_deny(db: Session, execution_id: str) -> ExecutionJudgement:
    """단계를 남긴 채 IN_PROGRESS인 NACL_ADD_DENY 실행 1건의 종료 판정. (Issue #297)

    여기로 오는 것은 **실행 도중 프로세스가 끊긴 차단**뿐이다. 정상 경로는 실행이
    끝난 그 주기에 dispatcher가 SUCCESS로 확정한다 — 규칙 삽입은 원자적이고 뒤따르는
    판정 축이 없기 때문이다. 그래도 판정 주체를 runner와 **짝으로** 둔다(ADR-0008 §6):
    짝이 어긋나면 중단된 실행이 재실행도 종료도 되지 않고 IN_PROGRESS에 남는다.

    **성공의 경계는 실자산이다.** 규칙이 들어갔는지는 단계 기록이 아니라 지금 NACL의
    그 슬롯에 백업 fingerprint와 같은 규칙이 있는지가 답한다 — 끊긴 지점이 어디든 그
    답은 같다.

    슬롯이 비어 있으면 삽입되지 않은 것이라 FAILED다. 자산이 바뀌지 않았으므로
    관제자 복구 목록을 닫아도 되돌릴 것이 남지 않는다.

    슬롯이 차 있는데 fingerprint가 다르면 **그 규칙은 우리 것이 아니다.** 성공으로
    확정하면 남의 규칙을 우리 차단으로 기록하게 되고, 그 기록을 근거로 NACL_RESTORE가
    그것을 삭제한다 — 삭제는 되돌릴 수 없다(ADR-0008 §5). 그래서 FAILED로 남긴다.

    조회하지 못하면 확정하지 않고 보류한다 — judge_revert_size와 같은 이유이며, 보류의
    재시도·소진은 record_verification_failure가 처분한다(Issue #249).
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_NACL_ADD_DENY:
        raise ValueError(f"NACL_ADD_DENY 실행이 아닙니다: {execution.runbook_id.value}")
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    record = (
        executions_repo.get_backup_record(db, execution.backup_record_id)
        if execution.backup_record_id is not None
        else None
    )
    if record is None:
        # 백업은 AWS 호출 이전에 commit된다 — 단계가 남았는데 레코드가 없다면 이 경로가
        # 만든 실행이 아니다. 되돌릴 근거가 없으므로 확정하고 수동 개입으로 넘긴다
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary="차단 판정 불가: 결속된 백업 레코드를 찾을 수 없습니다",
        )
    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "network-acl":
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=f"NACL ARN이 아닙니다: {execution.target_arn}",
        )

    try:
        expected = NaclRuleIndexBackup.model_validate(record.payload or {})
    except ValidationError as exc:
        # 우리가 쓴 것과 같은 모델로 읽는다 — 여기서 걸리면 이 경로가 만든 레코드가
        # 아니다. 대조할 fingerprint가 없으므로 성공이라 말할 수 없다
        logger.critical(
            "nacl_backup_payload_invalid",
            extra={
                "execution_id": execution_id,
                "backup_record_id": record.backup_record_id,
            },
        )
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=f"차단 판정 불가: 백업 payload가 계약을 벗어났습니다 ({exc.error_count()}건)",
        )

    entry, code = executor.current_nacl_entry(
        target.resource_id,
        target.region,
        rule_number=expected.rule_number,
        egress=expected.egress,
    )
    if code is not None and code is not PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND:
        # 자산 상태를 본 적이 없다 — 확정하면 검증기의 실패가 조치의 실패로 저장된다
        return ExecutionJudgement(
            defer_code=code,
            defer_reason=f"{code.value}: 차단 대상 NACL 조회 실패로 판정 보류",
        )
    if entry is None:
        # NACL 자체가 없는 경우(TARGET_NOT_FOUND)도 여기로 온다 — 어느 쪽이든 그
        # 차단은 지금 효력이 없고, 자산에 남은 변경도 없다
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=(
                f"차단 미완 — 규칙 {expected.rule_number}(인바운드)가 삽입되지 않았습니다"
            ),
        )
    if not executor.nacl_entry_fingerprint_matches(entry, expected):
        logger.critical(
            "nacl_slot_taken_by_other_rule",
            extra={
                "execution_id": execution_id,
                "rule_number": expected.rule_number,
                "network_acl_id": target.resource_id,
            },
        )
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=(
                f"차단 미완 — 규칙 번호 {expected.rule_number}에 다른 규칙이 있습니다."
                " 우리가 넣은 규칙이 아니므로 자동 삭제하지 않고 수동 개입으로 전환합니다"
            ),
        )
    return ExecutionJudgement(next_status=ExecutionStatus.SUCCESS)


def judge_nacl_restore(db: Session, execution_id: str) -> ExecutionJudgement:
    """단계를 남긴 채 IN_PROGRESS인 NACL_RESTORE 실행 1건의 종료 판정. (Issue #298)

    여기로 오는 것은 **실행 도중 끊긴 해제**뿐이다 — 삭제 호출이 5xx·연결 실패로 적용
    여부를 알 수 없게 끝났거나 프로세스가 죽은 경우다. 정상 경로는 dispatcher가 실행
    반환으로 확정한다. 판정 주체를 runner와 짝으로 두는 이유는 judge_nacl_add_deny와 같다
    (ADR-0008 §6).

    **성공의 경계는 실자산이다** — 지금 그 슬롯에 **우리 규칙**(백업 fingerprint와 같은
    규칙)이 없으면 해제는 이뤄진 것이다. 슬롯이 비었든 제3자 규칙이 새로 들어왔든 우리
    차단은 효력이 없다.

    우리 규칙이 그대로 있으면 삭제가 적용되지 않은 것이라 FAILED다(자산 변경 없음).
    **자동으로 다시 지우지 않는다** — 재개 단위는 실행이고(ADR-0008 §7), 끊긴 삭제를
    판정이 대신 이어 하면 판정이 실행이 된다.

    NACL 자체가 없으면 판정할 대상이 없다 — 성공이라 적으면 사라진 NACL이 "해제 완료"로
    기록되므로 FAILED로 두고 사람에게 넘긴다. 조회를 못 하면 보류한다(Issue #249).
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_NACL_RESTORE:
        raise ValueError(f"NACL_RESTORE 실행이 아닙니다: {execution.runbook_id.value}")
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    record = (
        executions_repo.get_backup_record(db, execution.backup_record_id)
        if execution.backup_record_id is not None
        else None
    )
    if record is None:
        # 결속은 첫 AWS 변경 이전에 커밋된다 — 단계가 남았는데 레코드가 없다면 이 경로가
        # 만든 실행이 아니다. 무엇을 지우려 했는지 모르므로 사람에게 넘긴다
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary="해제 판정 불가: 결속된 백업 레코드를 찾을 수 없습니다",
        )
    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "network-acl":
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=f"NACL ARN이 아닙니다: {execution.target_arn}",
        )
    expected = executor.nacl_rule_backup(record.payload)
    if expected is None:
        logger.critical(
            "nacl_backup_payload_invalid",
            extra={
                "execution_id": execution_id,
                "backup_record_id": record.backup_record_id,
            },
        )
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary="해제 판정 불가: 백업 payload가 규칙 fingerprint 계약을 벗어났습니다",
        )

    entry, code = executor.current_nacl_entry(
        target.resource_id,
        target.region,
        rule_number=expected.rule_number,
        egress=expected.egress,
    )
    if code is PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND:
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=(
                f"해제 판정 불가 — NACL {target.resource_id}를 찾을 수 없습니다."
                " 자동 재시도 없이 수동 확인으로 전환합니다"
            ),
        )
    if code is not None:
        return ExecutionJudgement(
            defer_code=code,
            defer_reason=f"{code.value}: 해제 대상 NACL 조회 실패로 판정 보류",
        )
    if entry is not None and executor.nacl_entry_fingerprint_matches(entry, expected):
        logger.critical(
            "nacl_restore_incomplete",
            extra={
                "execution_id": execution_id,
                "rule_number": expected.rule_number,
                "network_acl_id": target.resource_id,
            },
        )
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=(
                f"해제 미완 — 규칙 {expected.rule_number}(차단)이 그대로 남아 있습니다."
                " 자동 재시도 없이 수동 개입으로 전환합니다"
            ),
        )
    if entry is not None:
        # 우리 규칙은 없고 그 슬롯을 다른 규칙이 쓴다 — 해제는 이뤄졌다. 새 규칙은 우리가
        # 넣은 것이 아니라 건드리지 않았다는 사실만 남긴다
        logger.warning(
            "nacl_restore_slot_reused",
            extra={
                "execution_id": execution_id,
                "rule_number": expected.rule_number,
                "network_acl_id": target.resource_id,
            },
        )
    return ExecutionJudgement(next_status=ExecutionStatus.SUCCESS)


def judge_ebs_delete_unattached(db: Session, execution_id: str) -> ExecutionJudgement:
    """단계를 남긴 채 IN_PROGRESS인 EBS 삭제 실행 1건의 종료 판정. (Issue #369)

    여기로 오는 것은 **실행 도중 끊긴 삭제**뿐이다. 정상 경로는 실행이 끝난 그 주기에
    dispatcher가 반환값으로 확정한다 — 성공의 경계가 실행 안에 있기 때문이다(삭제는
    원자적이고 뒤따르는 판정 축이 없다). 판정 주체를 runner와 **짝으로** 두는 이유는
    judge_nacl_add_deny와 같다(ADR-0008 §6).

    **성공의 경계는 "AWS가 삭제를 접수했다"** 이다 — 정상 경로도 delete_volume 200으로
    확정한다(dispatcher). 여기서는 그 경계를 실자산에서 다시 읽는다. 끊긴 지점이 스냅숏
    직후든 삭제 호출 도중이든 묻는 것은 같다. 단계 기록은 "어디까지 갔는가"만 말하고
    "접수됐는가"는 말하지 못한다(삭제 호출이 5xx로 끊겨도 적용됐을 수 있다).

    그래서 **조회에 잡혔다는 것만으로 실패가 아니다.** `deleting`·`deleted`는 삭제가 이미
    들어갔다는 증거이고 available로 돌아오지 않으므로 SUCCESS다(executor.
    volume_delete_accepted). AWS는 삭제를 받은 뒤 볼륨을 몇 분간 deleting에 둘 수 있어
    (DeleteVolume API 문서), 이 구간을 남아 있는 볼륨으로 세면 **실제로 지워진 삭제가
    실패로 확정되고 그 뒤로는 다시 묻지 않는다**(PR #390 리뷰).

    그 밖의 상태로 남아 있으면 삭제되지 않은 것이라 FAILED다. 스냅숏이 만들어진 채 실패했을
    수 있지만 **자동으로 지우지 않는다** — 그 스냅숏은 되살릴 근거이고, 다음 회차가
    같은 볼륨을 다시 후보로 올리면 스냅숏을 새로 만든다(중복은 비용이지 손실이 아니다).

    조회하지 못하면 확정하지 않고 보류한다 — judge_nacl_add_deny와 같은 이유이며,
    보류의 재시도·소진은 record_verification_failure가 처분한다(Issue #249).
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_EBS_DELETE_UNATTACHED:
        raise ValueError(
            f"EBS_DELETE_UNATTACHED 실행이 아닙니다: {execution.runbook_id.value}"
        )
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "volume":
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=f"EBS 볼륨 ARN이 아닙니다: {execution.target_arn}",
        )

    volume, code = executor.current_volume(target.resource_id, target.region)
    if code is not None and code is not PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND:
        # 자산 상태를 본 적이 없다 — 확정하면 검증기의 실패가 조치의 실패로 저장된다
        return ExecutionJudgement(
            defer_code=code,
            defer_reason=f"{code.value}: 삭제 대상 볼륨 조회 실패로 판정 보류",
        )
    if volume is None:
        # InvalidVolume.NotFound — 볼륨이 없다. 삭제가 적용된 것이다
        return ExecutionJudgement(next_status=ExecutionStatus.SUCCESS)
    if executor.volume_delete_accepted(volume):
        # deleting·deleted — AWS가 삭제를 받아 진행 중이다. 여기서 FAILED로 닫으면
        # 판정이 한 번뿐이라(종료는 되돌아오지 않는다) 성공한 삭제가 실패로 남는다
        return ExecutionJudgement(next_status=ExecutionStatus.SUCCESS)
    return ExecutionJudgement(
        next_status=ExecutionStatus.FAILED,
        error_summary=(
            f"삭제 미완 — 볼륨 {target.resource_id}이 아직 있습니다"
            f"(state={volume.get('State') or '알 수 없음'})"
        ),
    )


def judge_sg_delete_isolated(db: Session, execution_id: str) -> ExecutionJudgement:
    """단계를 남긴 채 IN_PROGRESS인 SG 삭제 실행 1건의 종료 판정. (Issue #368)

    여기로 오는 것은 **실행 도중 끊긴 삭제**뿐이다 — 삭제 호출이 5xx·연결 실패로 적용
    여부를 알 수 없게 끝났거나 프로세스가 죽은 경우다. 정상 경로는 실행이 끝난 그
    주기에 dispatcher가 반환값으로 확정한다. 판정 주체를 runner와 **짝으로** 두는 이유는
    judge_nacl_add_deny와 같다(ADR-0008 §6).

    **성공의 경계는 실자산이다** — 지금 그 SG가 있는지가 답한다. 단계 기록은 "어디까지
    갔는가"만 말하고 "지워졌는가"는 말하지 못한다.

    **이 런북은 `_AUTO_ROLLBACK_ON_ASSET_CHANGE`에 없다**(dispatcher.py). 짝
    `SG_RECREATE`가 `HUMAN_ONLY`라 시스템이 스스로 발동할 수 없기 때문이며, 그래서
    "적용 여부 불명확"이 가는 곳은 자동 원복이 아니라 이 현물 판정이다.

    SG가 남아 있으면 삭제되지 않은 것이라 FAILED다. **자동으로 다시 지우지 않는다** —
    재개 단위는 실행이고(ADR-0008 §7), 끊긴 삭제를 판정이 대신 이어 하면 판정이 실행이
    된다. 자산이 그대로이므로 되돌릴 것도 남지 않는다.

    조회하지 못하면 확정하지 않고 보류한다 — judge_ebs_delete_unattached와 같은 이유이며,
    보류의 재시도·소진은 record_verification_failure가 처분한다(Issue #249).
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_SG_DELETE_ISOLATED:
        raise ValueError(
            f"SG_DELETE_ISOLATED 실행이 아닙니다: {execution.runbook_id.value}"
        )
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    if execution.backup_record_id is None:
        # 백업은 AWS 삭제 호출 이전에 commit된다 — 단계가 남았는데 결속이 없다면 이
        # 경로가 만든 실행이 아니다. SG가 사라졌더라도 SUCCESS로 적으면 되살릴 근거
        # 없는 복구 버튼이 서므로(EXECUTION_RECOVERABLE_STATUSES) 사람에게 넘긴다
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary="삭제 판정 불가: 결속된 백업 레코드를 찾을 수 없습니다",
        )
    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "security-group":
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=f"보안 그룹 ARN이 아닙니다: {execution.target_arn}",
        )

    group, code = executor.current_security_group(target.resource_id, target.region)
    if code is not None and code is not PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND:
        # 자산 상태를 본 적이 없다 — 확정하면 검증기의 실패가 조치의 실패로 저장된다
        return ExecutionJudgement(
            defer_code=code,
            defer_reason=f"{code.value}: 삭제 대상 보안 그룹 조회 실패로 판정 보류",
        )
    if group is None:
        # InvalidGroup.NotFound — SG가 없다. 삭제가 적용된 것이다
        return ExecutionJudgement(next_status=ExecutionStatus.SUCCESS)
    logger.warning(
        "sg_delete_incomplete",
        extra={"execution_id": execution_id, "group_id": target.resource_id},
    )
    return ExecutionJudgement(
        next_status=ExecutionStatus.FAILED,
        error_summary=(
            f"삭제 미완 — 보안 그룹 {target.resource_id}이 아직 있습니다."
            " 자동 재시도 없이 수동 확인으로 전환합니다"
        ),
    )


def _target_deregistered(state: str | None) -> bool:
    """TG가 이 대상에 새 트래픽을 보내지 않는가 — 미등록이거나 드레이닝 중."""
    return state is None or state == executor.TARGET_DRAINING_STATE


def judge_ec2_isolate(db: Session, execution_id: str) -> ExecutionJudgement:
    """단계를 남긴 채 IN_PROGRESS인 격리 실행 1건의 종료 판정. (§2-1 B2)

    자동 발동과 관제자 승인 모두 변경 호출 성공 뒤에도 여기서 상태를 확인한다.
    **실행 도중 끊긴 격리**와 **자산이 바뀐 채 실패한 격리**도 여기로 온다 — 짝
    `EC2_UNISOLATE`가 `HUMAN_ONLY`라 dispatcher가 자동 원복이 아니라 다음 주기의 현물
    판정으로 보낸다. 판정 주체를 runner와 **짝으로** 두는 이유는 judge_nacl_add_deny와
    같다(ADR-0008 §6).

    **성공의 경계는 실자산이다** — 백업의 모든 ENI에 격리 SG 하나만 붙어 있고, 백업의
    등록(TG·포트)이 빠져 있으면(미등록 또는 `draining`) 격리가 된 것이다.

    **자동으로 마저 격리하지 않는다** — 재개 단위는 실행이고(ADR-0008 §7), 끊긴 격리를
    판정이 이어 하면 판정이 실행이 된다.

    **부분 적용은 FAILED로 확정하고 CRITICAL로 알린다.** 지금 실행 상태 계약에는 "자산이
    바뀐 채 실패했고 사람 승인 원복만 허용되는" 자리가 없다 — ROLLBACK_INITIATED는 자동
    원복을 발동하고(UNISOLATE는 HUMAN_ONLY), UNVERIFIED는 조회 실패 기록을 요구한다(DB
    CheckConstraint). 성공으로 적으면 열린 ENI가 남은 인스턴스를 "격리됨"으로 보고하게
    되므로, 사실대로 실패로 두고 error_summary에 무엇이 바뀌었는지와 원복 근거(백업 레코드)
    를 남긴다. 이 경우 [원클릭 해제]가 열리지 않으므로 복원은 수동이다 — MVP 처분이며
    상태 계약 보강은 Post-MVP(#435)다.

    조회하지 못하면 확정하지 않고 보류한다(Issue #249).
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_EC2_ISOLATE:
        raise ValueError(f"EC2_ISOLATE 실행이 아닙니다: {execution.runbook_id.value}")
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    record = (
        executions_repo.get_backup_record(db, execution.backup_record_id)
        if execution.backup_record_id is not None
        else None
    )
    if record is None:
        # 백업은 AWS 호출 이전에 commit된다 — 단계가 남았는데 레코드가 없다면 이 경로가
        # 만든 실행이 아니다. 무엇을 바꿨는지 대조할 근거가 없으므로 사람에게 넘긴다
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary="격리 판정 불가: 결속된 백업 레코드를 찾을 수 없습니다",
        )
    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "instance":
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=f"인스턴스 ARN이 아닙니다: {execution.target_arn}",
        )
    expected = executor.sg_tg_mapping_backup(record.payload)
    params = _ec2_isolate_params(db, execution)
    if expected is None or params is None:
        logger.critical(
            "isolate_judgement_inputs_invalid",
            extra={
                "execution_id": execution_id,
                "backup_record_id": record.backup_record_id,
            },
        )
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary="격리 판정 불가: 백업 payload 또는 실행 파라미터가 계약을 벗어났습니다",
        )

    backup_record_id = record.backup_record_id
    db.rollback()
    current, code = executor.current_eni_security_groups(
        target.resource_id, target.region
    )
    if code is PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND:
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=f"격리 판정 불가 — 인스턴스 {target.resource_id}를 찾을 수 없습니다",
        )
    if code is not None:
        return ExecutionJudgement(
            defer_code=code,
            defer_reason=f"{code.value}: 격리 대상 ENI 조회 실패로 판정 보류",
        )
    state, code = executor.current_target_registration(
        expected.target_group_arn,
        target.resource_id,
        expected.target_port,
        target.region,
    )
    if code is PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND:
        # TG 자체가 없다 — 그 TG에서 오는 트래픽도 없으므로 등록은 빠진 것으로 센다
        state, code = None, None
    if code is not None:
        return ExecutionJudgement(
            defer_code=code,
            defer_reason=f"{code.value}: Target Group 등록 조회 실패로 판정 보류",
        )

    enis = [eni.network_interface_id for eni in expected.network_interfaces]
    isolated = [eni for eni in enis if current.get(eni) == [params.isolation_group_id]]
    untouched = [
        eni.network_interface_id
        for eni in expected.network_interfaces
        if set(current.get(eni.network_interface_id) or ())
        == set(eni.security_group_ids)
    ]
    deregistered = _target_deregistered(state)

    if deregistered and len(isolated) == len(enis):
        # TG/ENI 판정이 SUCCESS의 전부다. 끊긴 격리가 보호에 닿지 못했다면 잔여만 명시한다
        _interrupted_protection_residual(
            db, execution, expected.scale_in_protection, phase="PROTECT"
        )
        return ExecutionJudgement(next_status=ExecutionStatus.SUCCESS)
    if not deregistered and len(untouched) == len(enis):
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary="격리 미적용 — TG 등록과 ENI SG가 조치 이전 그대로입니다(자산 변경 없음)",
        )
    detail = (
        f"격리 미완(부분 적용) — TG 등록 {'해제됨' if deregistered else '유지'},"
        f" 격리 SG가 붙은 ENI {len(isolated)}/{len(enis)}."
        f" [원클릭 해제] 대상이 아니므로 백업 레코드 {backup_record_id}의 값으로"
        " 수동 복원이 필요합니다"
    )
    logger.critical(
        "ec2_isolate_partial",
        extra={
            "execution_id": execution_id,
            "instance_id": target.resource_id,
            "isolated_enis": len(isolated),
            "total_enis": len(enis),
            "deregistered": deregistered,
        },
    )
    return ExecutionJudgement(
        next_status=ExecutionStatus.FAILED, error_summary=detail[:1024]
    )


def _autoscaling_planned_names(plan: AutoscalingExecutionPlan) -> str:
    """계획이 정한 자원 이름. **존재를 확인한 것이 아니라 계획한 이름**이다 — 호출부가 그렇게 적는다."""
    return (
        f"image={plan.image_name}, launch_template={plan.launch_template_name},"
        f" asg={plan.asg_name}, policy={plan.scaling_policy_name}"
    )


def _stored_autoscaling_plan(
    db: Session, execution_id: str
) -> AutoscalingExecutionPlan | None:
    stored = executions_repo.get_autoscaling_plan(db, execution_id)
    if stored is None:
        return None
    try:
        return AutoscalingExecutionPlan.model_validate(stored)
    except ValidationError:
        return None


def _autoscaling_hold_context(db: Session, execution: models.ActionExecution) -> str:
    """보류로 확정하는 Auto Scaling 실행의 요약에 덧붙일 계획 이름. 다른 런북·계획 없음은 빈 문자열.

    소진 보류의 error_summary에는 사유 코드와 횟수뿐이라, 조회하지 못한 자원이 무엇인지
    저장된 계획에서 읽어 싣는다(요약 문자열을 해석하지 않는다).
    """
    if execution.runbook_id is not RunbookId.RUNBOOK_EC2_ENABLE_AUTOSCALING:
        return ""
    plan = _stored_autoscaling_plan(db, execution.execution_id)
    if plan is None:
        return ""
    return f" 계획한 자원(존재 미확인): {_autoscaling_planned_names(plan)}."


def _record_autoscaling_observation(
    db: Session,
    execution: models.ActionExecution,
    summary: str,
    *,
    query_failed: bool = False,
) -> None:
    """단계 5에 읽기 전용 관측 요약을 남기고 commit한다.

    관측 자체는 성공이고 AWS를 바꾸지 않았다(SUCCESS·NOT_APPLIED). 구성이 갖춰졌는지는
    요약과 실행의 확정 상태가 말한다 — 이 단계를 의도로 되읽는 코드는 없다.
    조회하지 못한 관측(query_failed)은 SUCCESS가 아니라 FAILED·NOT_APPLIED다 — 관측을
    못 했다는 사실과 사유를 error_summary로 남기며, 자원 변경은 주장하지 않는다.
    판정이 확정 전에 끊겨 다시 오면 같은 단계를 갱신한다.
    """
    step = ExecutionStepResult(
        sequence=_AUTOSCALING_JUDGEMENT_SEQUENCE,
        affected_arn=execution.target_arn,
        step_type="AUTOSCALING_JUDGEMENT",
        aws_operation="autoscaling.inspect(read-only)",
        status=ExecutionStepStatus.FAILED
        if query_failed
        else ExecutionStepStatus.SUCCESS,
        effect=ExecutionEffect.NOT_APPLIED,
        result_summary=None if query_failed else summary[:1024],
        error_summary=summary[:1024] if query_failed else None,
        occurred_at=datetime.now(UTC),
    )
    existing = {
        s.sequence for s in executions_repo.list_steps(db, execution.execution_id)
    }
    if _AUTOSCALING_JUDGEMENT_SEQUENCE in existing:
        executions_repo.update_step_result(
            db, step, execution_id=execution.execution_id
        )
    else:
        executions_repo.add_step(db, step, execution_id=execution.execution_id)
    db.commit()


def judge_ec2_enable_autoscaling(db: Session, execution_id: str) -> ExecutionJudgement:
    """단계를 남긴 IN_PROGRESS인 Auto Scaling 활성화 실행 1건의 종료 판정. (Issue #446)

    정상 경로(실행 반환 직후)와 실행 도중 끊긴 경로가 같은 관측을 쓴다 — 저장된 계획이
    가리키는 자원을 **읽기만** 한다. 끊긴 실행을 이어 쓰지 않고(재개·보상 삭제·재사용
    없음), 부분 구성은 이름 붙은 잔여물과 함께 FAILED로 사람에게 넘긴다.

    - ready → SUCCESS. 원본 인스턴스 유지, 애플리케이션 서비스 가능 여부는 미검증.
    - incomplete → FAILED. 아직 만들어지는 중인 정상 대기를 조회 실패로 위장하지 않는다.
    - query_failed → 보류. 재시도·소진(UNVERIFIED)은 record_verification_failure 몫이다.

    관측 요약은 단계 5에 남겨 현재 API로 보이게 한다. 조회 실패도 FAILED·NOT_APPLIED로
    단계를 남기며, 조회 실패 사유와 계획한 자원(존재 미확인)을 기록한다.
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_EC2_ENABLE_AUTOSCALING:
        raise ValueError(
            f"EC2_ENABLE_AUTOSCALING 실행이 아닙니다: {execution.runbook_id.value}"
        )
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    stored = executions_repo.get_autoscaling_plan(db, execution_id)
    plan: AutoscalingExecutionPlan | None = None
    if stored is not None:
        try:
            plan = AutoscalingExecutionPlan.model_validate(stored)
        except ValidationError:
            plan = None
    if (
        plan is None
        or plan.execution_id != execution_id
        or plan.target_arn != execution.target_arn
    ):
        # 단계는 계획이 commit된 뒤에만 생긴다 — 계획이 없거나 어긋나면 이 경로가 만든
        # 실행이 아니다. 무엇을 관측할지 모르므로 사람에게 넘긴다
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary="Auto Scaling 판정 불가: 저장된 실행 계획을 확인할 수 없습니다",
        )
    # 읽기 트랜잭션을 닫는다 — 관측 동안 DB 트랜잭션을 쥐지 않는다
    db.commit()

    inspection = executor.inspect_ec2_autoscaling(plan)
    if inspection.status == "query_failed":
        # 관측을 못 했어도 무엇을 못 봤는지는 남긴다 — 계획한 이름(존재 미확인)과
        # 실제로 관측된 상태(요약)를 구분해 적는다. 보류 횟수·재시도는 그대로다
        _record_autoscaling_observation(
            db,
            execution,
            f"[query_failed:{inspection.reason_code.value}] 계획한 자원(존재 미확인):"
            f" {_autoscaling_planned_names(plan)}. 관측: {inspection.summary}"
            f" — {_AUTOSCALING_UNVERIFIED_NOTE}",
            query_failed=True,
        )
        return ExecutionJudgement(
            defer_code=inspection.reason_code,
            defer_reason=(
                f"{inspection.reason_code.value}: Auto Scaling 구성 조회 실패로 판정 보류"
                f" — {inspection.summary}"
            )[:1024],
        )

    ready = inspection.status == "ready"
    label = "ready" if ready else "incomplete"
    _record_autoscaling_observation(
        db,
        execution,
        f"[{label}] {inspection.summary} — {_AUTOSCALING_UNVERIFIED_NOTE}",
    )
    if ready:
        return ExecutionJudgement(next_status=ExecutionStatus.SUCCESS)
    return ExecutionJudgement(
        next_status=ExecutionStatus.FAILED,
        error_summary=(
            f"Auto Scaling 구성 미완 — {inspection.summary}."
            " 보상 삭제·재사용 없이 수동 확인으로 전환합니다"
        )[:1024],
    )


# --- 실행 종료 확정 (Issue #232) -------------------------------------------------


@dataclass(frozen=True)
class ExecutionClosure:
    """종료 확정 1건의 결과 — commit 이후 발행에 쓸 재료다.

    발행은 여기서 하지 않는다. 이 계층이 앱 상태(RealtimeManager)를 알게 되면
    업무 흐름이 전송 채널에 묶이므로, 라우터와 같은 경계를 쓴다 — commit 이후
    발행은 호출부 몫이다(routers/incidents.py 헤더).
    """

    incident_id: str
    execution_id: str
    execution_status: ExecutionStatus
    execution_updated_at: datetime
    incident_status: IncidentStatus
    incident_updated_at: datetime


def _incident_status_after(
    db: Session,
    incident_id: str,
    *,
    closed_execution_id: str,
    closed_status: ExecutionStatus,
    also_closed: tuple[str, ...] = (),
) -> IncidentStatus:
    """실행 하나가 확정된 뒤 Incident가 있어야 할 상태.

    목적 상태는 실행의 성패가 아니라 **그 인시던트에 남은 것**이 정한다. 상세 응답
    계약(api/incidents.py)이 상태와 자식 목록의 정합을 강제하기 때문이다 —
    ACTION_IN_PROGRESS는 진행 중 실행 1개 이상을, AWAITING_APPROVAL은 제안 1개
    이상과 진행 중 실행 없음을, FAILED는 빈 제안 목록을 요구한다. 성패로 정하면
    "실패했는데 다른 제안이 남은" 건이 그 계약을 깬다.

    남은 것이 없을 때만 **방금 확정된 실행의 결과**가 목적 상태를 가른다. 조치가 제
    갈 데까지 갔으면(EXECUTION_SETTLED_STATUSES) 관제자 종료 판단만 남은 것이므로
    AWAITING_CLOSURE, 그렇지 않으면 흐름을 더 진행할 수 없으므로 FAILED다. 성공을
    FAILED로 접으면 계약은 통과하지만 화면이 성공한 조치를 '진행 불가'로 그린다
    (PR #236 리뷰 §2-②가 남긴 미정 분기 — Issue #240에서 확정).

    also_closed는 **같은 트랜잭션에서 함께 종료 상태로 옮긴 다른 실행**이다 — 원복
    자식이 끝나면 원본도 같이 확정되므로(close_execution), 그 원본을 세션이 든 옛
    상태(ROLLBACK_INITIATED)로 다시 세면 영원히 "진행 중 실행이 있다"가 된다.

    RESOLVED로는 옮기지 않는다. DB 제약은 판단 없는 RESOLVED를 허용하지만
    (db/models.py resolution_with_resolved_status), 시스템이 먼저 옮기면 관제자 종료
    API가 멱등 경로로 떨어져(resolve_incident) 종료 판단이 영구히 비어 있는 채로
    남는다 (Issue #199). ANALYZING도 AI 분석 미완을 뜻해 실행이 끝난 뒤 갈 자리가
    아니다.
    """
    settled_now = {closed_execution_id, *(also_closed or ())}
    still_running = closed_status in EXECUTION_NON_TERMINAL_STATUSES or any(
        row.status in EXECUTION_NON_TERMINAL_STATUSES
        # 방금 옮긴 행은 세션이 옛 상태를 들고 있을 수 있어 인자로 받은 값을 쓴다
        for row in executions_repo.list_by_incident(db, incident_id)
        if row.execution_id not in settled_now
    )
    if still_running:
        return IncidentStatus.ACTION_IN_PROGRESS
    if incidents_repo.list_candidates(
        db, incident_id, status=CandidateStatus.EXECUTABLE
    ):
        return IncidentStatus.AWAITING_APPROVAL
    if closed_status in EXECUTION_SETTLED_STATUSES:
        return IncidentStatus.AWAITING_CLOSURE
    return IncidentStatus.FAILED


# 자식 실행의 결과가 원본에 남기는 확정 상태. 자식이 갖는 종료 상태는 DB CheckConstraint
# (rollback_child_status)가 SUCCESS·FAILED로 묶으므로 표도 두 줄이다.
_ORIGIN_STATUS_AFTER_ROLLBACK: dict[ExecutionStatus, ExecutionStatus] = {
    ExecutionStatus.SUCCESS: ExecutionStatus.ROLLED_BACK,
    ExecutionStatus.FAILED: ExecutionStatus.ROLLBACK_FAILED,
}


def _lock_rollback_origin(
    db: Session, execution: models.ActionExecution
) -> models.ActionExecution | None:
    """이 실행이 되돌리려는 원본. 롤백 자식이 아니면 None.

    자식을 잠근 뒤에 잠근다 — 잠금 방향을 자식 → 원본으로 고정하지 않으면 관제자
    복구 접수(_recoverable_origin은 원본만 잠근다)와 엇갈릴 수 있다.
    """
    if execution.parent_execution_id is None:
        return None
    origin = executions_repo.lock_execution(db, execution.parent_execution_id)
    if origin is None:
        raise ValueError(
            f"롤백 자식이 가리키는 원본이 없습니다: {execution.parent_execution_id}"
        )
    return origin


def _settle_rollback_origin(
    db: Session,
    origin: models.ActionExecution | None,
    *,
    child_status: ExecutionStatus,
) -> tuple[str, ...]:
    """원복 결과를 원본에 확정한다. 함께 옮긴 실행 ID를 돌려준다.

    원본이 이미 종료 상태면 옮기지 않는다 — 관제자가 두 번째 복구를 접수할 수 없는
    구조라(_recoverable_origin) 정상 경로에서는 오지 않지만, 확정이 두 번 오면
    나중 것이 먼저 내린 판단을 덮어쓴다.

    자식이 아직 비종료면 원본도 그대로 둔다. "되돌리는 중"인 원본의 상태가
    ROLLBACK_INITIATED이며, 그것이 곧 자동 원복이 개시됐다는 기록이다.
    """
    if origin is None:
        return ()
    next_status = _ORIGIN_STATUS_AFTER_ROLLBACK.get(child_status)
    if next_status is None:
        return ()
    if origin.status not in EXECUTION_RECOVERABLE_STATUSES:
        # 복구가 열려 있던 상태(SUCCESS·ROLLBACK_INITIATED)에서만 옮긴다. 이미
        # ROLLED_BACK·ROLLBACK_FAILED로 확정된 원본의 판단을 덮어쓰지 않는다.
        return ()
    if not executions_repo.update_execution_status(
        db,
        origin.execution_id,
        expected=origin.status,
        next_status=next_status,
        # 성공으로 끝났던 원본의 종료 시각은 그대로 둔다 — 그 조치가 끝난 시각이고,
        # 되돌린 시각은 자식 실행 행이 갖는다
        finished_at=(None if origin.finished_at is not None else datetime.now(UTC)),
    ):
        raise ValueError(f"원본 실행 상태 전이 실패: {origin.execution_id}")
    logger.info(
        "rollback_origin_settled",
        extra={
            "execution_id": origin.execution_id,
            "next_status": next_status.value,
            "child_status": child_status.value,
        },
    )
    return (origin.execution_id,)


# 원본의 완료 실패 중 확정 상태 자체가 사유인 것. UNVERIFIED(결과 확인 불가)는 같은 보류 사유로 끝난 FAILED(변경 없이
# 실패)와 갈려야 하고, ROLLBACK_INITIATED 는 원래 조치가 실패했다는 사실이지 원복이 끝났다는 사실이 아니다
_COMPLETE_FAILED_BY_STATUS: frozenset[ExecutionStatus] = frozenset(
    {ExecutionStatus.UNVERIFIED, ExecutionStatus.ROLLBACK_INITIATED}
)


def _closure_event(
    execution: models.ActionExecution,
    *,
    previous_status: ExecutionStatus,
    next_status: ExecutionStatus,
    typed_reason: str | None,
) -> tuple[PlatformEventAction, PlatformEventOutcome, str | None] | None:
    """확정 전이 1건 → 플랫폼 활동 로그의 (행동, 결과, 사유). 이 경로에 없는 전이는 None(남기지 않음).

    - 원복 자식(부모 있음) IN_PROGRESS → SUCCESS · FAILED 는 그 자식의 ACTION_ROLLBACK 이다. 자식이 옮긴 원본
      확정(ROLLED_BACK · ROLLBACK_FAILED)은 자식 행이 잇는 같은 사실이라 따로 남기지 않는다.
    - 그 밖의 실행(차단 만료 해제 포함) IN_PROGRESS → SUCCESS 는 ACTION_COMPLETE 성공, FAILED · UNVERIFIED ·
      ROLLBACK_INITIATED 는 실패다. FAILED 의 사유는 이미 가진 typed 사유(시작 관문 코드 · 판정 보류 사유), 없으면
      FAILED 다. UNVERIFIED · ROLLBACK_INITIATED 의 사유는 typed 사유와 무관하게 그 상태다 — 같은 보류 사유가
      FAILED 로도 UNVERIFIED 로도 끝나므로(_held_outcome) 사유가 상태를 덮으면 둘이 갈리지 않는다.
    - 자동 원복을 시작하지 못한 원본(ROLLBACK_INITIATED → ROLLBACK_FAILED)은 원본의 ACTION_ROLLBACK 실패다.
    """
    S, F = PlatformEventOutcome.SUCCEEDED, PlatformEventOutcome.FAILED
    rollback_failed = ExecutionStatus.ROLLBACK_FAILED.value
    if previous_status is ExecutionStatus.IN_PROGRESS:
        if execution.parent_execution_id is not None:
            if next_status is ExecutionStatus.SUCCESS:
                return PlatformEventAction.ACTION_ROLLBACK, S, None
            if next_status is ExecutionStatus.FAILED:
                return PlatformEventAction.ACTION_ROLLBACK, F, rollback_failed
            return None
        if next_status is ExecutionStatus.SUCCESS:
            return PlatformEventAction.ACTION_COMPLETE, S, None
        if next_status is ExecutionStatus.FAILED:
            return PlatformEventAction.ACTION_COMPLETE, F, typed_reason or next_status.value
        if next_status in _COMPLETE_FAILED_BY_STATUS:
            return PlatformEventAction.ACTION_COMPLETE, F, next_status.value
        return None
    if (
        previous_status is ExecutionStatus.ROLLBACK_INITIATED
        and next_status is ExecutionStatus.ROLLBACK_FAILED
    ):
        return PlatformEventAction.ACTION_ROLLBACK, F, rollback_failed
    return None


def close_execution(
    db: Session,
    execution_id: str,
    *,
    next_status: ExecutionStatus,
    error_summary: str | None = None,
    keep_verification_hold: bool = False,
    blocked_by: ErrorCode | None = None,
    completion_reason: str | None = None,
) -> ExecutionClosure | None:
    """실행 상태 확정과 Incident 전이를 **한 트랜잭션**으로 커밋한다. (Issue #232)

    **확정한 전이 1건마다 플랫폼 활동 로그를 같은 트랜잭션에 남긴다**(#589, _closure_event). None 이면 남기지
    않는다. blocked_by 는 시작 관문이 단계 0건 실행을 거절한 코드다(dispatcher — 정지 테넌트) — 그 거절을
    ACTION_BLOCK 으로 함께 남기고 완료 실패의 사유로도 쓴다. completion_reason 은 완료 실패 사유 코드만
    전달한다(대상 변화로 시작하지 않은 실행). error_summary 는 사유로 읽지 않는다.

    나눠 커밋하면 그 사이의 조회가 "ACTION_IN_PROGRESS인데 진행 중인 실행이 없는"
    인시던트를 보게 되고, 상세 응답 계약(api/incidents.py)이 그 조합을 거절해 상세
    조회가 500이 된다.

    None은 실패가 아니라 **이미 다른 주체가 확정한 실행**이라는 뜻이다 — 잠근 뒤
    상태를 다시 보므로 여기까지 두 번 들어와도 확정은 한 번이다.

    **롤백 자식이 끝나면 원본도 같은 트랜잭션에서 확정한다** — 자식 SUCCESS면 원본은
    ROLLED_BACK, 자식 FAILED면 ROLLBACK_FAILED다(Issue #241). 나눠 커밋하면 그 사이의
    조회가 "되돌리기는 끝났는데 원본은 아직 원복 중"인 인시던트를 보고, 상세 응답의
    자식 목록과 상태가 어긋난다. 자동 발동이든 관제자 요청이든 같다 — 확정의 근거는
    발동 주체가 아니라 자식의 결과다.

    **판정 불가 보류 기록은 지운다**(Issue #249). 확정은 판정이 내려졌다는 뜻이라 "지금
    확인하지 못했다"는 기록이 더는 사실이 아니다 — 남겨 두면 성공한 실행에 경고가
    그려진다. keep_verification_hold는 재시도를 소진해 보류 자체로 확정하는 호출
    (record_verification_failure) 하나만 쓴다.

    잠금 순서는 실행(자식 → 원본) → Incident로 고정한다(reserve_execution과 같은
    방향). 엇갈리면 두 경로가 서로를 기다린다.
    """
    execution = executions_repo.lock_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.status not in EXECUTION_NON_TERMINAL_STATUSES:
        return None

    origin = _lock_rollback_origin(db, execution)
    previous_status = execution.status
    verification_reason = execution.verification_reason_code
    incident_id = execution.incident_id
    incident = incidents_repo.lock_incident(db, incident_id)
    if incident is None:
        raise ValueError(f"실행이 가리키는 인시던트가 없습니다: {incident_id}")

    moved = executions_repo.update_execution_status(
        db,
        execution_id,
        expected=execution.status,
        next_status=next_status,
        error_summary=error_summary,
        finished_at=(
            datetime.now(UTC) if next_status in EXECUTION_TERMINAL_STATUSES else None
        ),
        clear_verification_hold=not keep_verification_hold,
    )
    if not moved:
        # 행을 잠그고 들어왔으므로 여기까지 와서 실패할 이유가 없다. 그래도
        # 통과시키지 않는다 — 실행은 그대로인데 Incident만 옮겨 가면 상세 응답이
        # 깨진다. commit 없이 예외를 던지므로 세션 정리에서 되돌아간다
        raise ValueError(f"실행 상태 전이 실패: {execution_id}")

    settled_origin = _settle_rollback_origin(db, origin, child_status=next_status)
    target = _incident_status_after(
        db,
        incident_id,
        closed_execution_id=execution_id,
        closed_status=next_status,
        also_closed=settled_origin,
    )
    status_changed = incident.status is not target
    if status_changed:
        if not incidents_repo.update_incident_status(
            db,
            incident_id,
            expected=incident.status,
            next_status=target,
            clear_resolution=incident.status is IncidentStatus.RESOLVED,
        ):
            raise ValueError(f"Incident 상태 전이 실패: {incident_id}")
    else:
        # 상태는 그대로여도 상세 응답의 자식 목록이 바뀌었으므로 updated_at은 올린다
        incidents_repo.touch_incident(db, incident_id)

    auto_rollback_failed = (
        execution.parent_execution_id is not None
        and execution.trigger_source is TriggerSource.AUTO_ON_FAILURE
        and bool(settled_origin)
        and next_status is ExecutionStatus.FAILED
    )
    has_execution_steps = (
        (keep_verification_hold or auto_rollback_failed)
        and bool(executions_repo.list_steps(db, execution_id))
    )
    guardrail_rejected = False
    rejection_reason = None
    if auto_rollback_failed and not has_execution_steps and not keep_verification_hold:
        evaluation = guardrails_repo.latest_for_execution(db, execution_id)
        if evaluation is not None and evaluation.result is GuardrailDecision.FAIL:
            guardrail_rejected = True
            rejection_reason = next(
                (step["reason_code"] for step in evaluation.steps
                 if step["step"] == evaluation.failed_step and step["reason_code"] is not None),
                None,
            )
    fact = notification_events.classify_execution_transition(
        runbook_id=execution.runbook_id,
        trigger_source=execution.trigger_source,
        parent_execution_id=execution.parent_execution_id,
        previous_status=previous_status,
        next_status=next_status,
        verification_held=keep_verification_hold,
        has_execution_steps=has_execution_steps,
        origin_settled=bool(settled_origin),
        guardrail_rejected=guardrail_rejected,
    )
    if fact is not None:
        # Core UPDATE의 확정 시각을 같은 트랜잭션에서 읽는다. 아직 commit하지 않는다.
        db.refresh(execution)
        notification_events.record(
            db,
            incident=incident,
            execution=origin if fact.use_origin else execution,
            related_execution_id=execution.execution_id if fact.use_origin else None,
            kind=fact.kind,
            phase=fact.phase,
            outcome=fact.outcome,
            trigger_source=fact.trigger_source,
            execution_status=(
                _ORIGIN_STATUS_AFTER_ROLLBACK[next_status] if fact.use_origin else next_status
            ),
            reason_code=(
                rejection_reason if guardrail_rejected else verification_reason.value
                if keep_verification_hold and verification_reason is not None else None
            ),
            occurred_at=execution.updated_at,
        )
    closed = _closure_event(
        execution,
        previous_status=previous_status,
        next_status=next_status,
        typed_reason=(
            blocked_by.value if blocked_by is not None
            else completion_reason if completion_reason is not None
            else verification_reason.value
            if keep_verification_hold and verification_reason is not None else None
        ),
    )
    if closed is not None:
        action, outcome, reason = closed
        platform_events_repo.record_platform_event(
            db,
            action,
            platform_events_repo.SYSTEM,
            outcome=outcome,
            tenant_id=execution.tenant_id,
            target_id=execution.execution_id,
            details=None if reason is None else {"reason_code": reason},
        )
    if blocked_by is not None:
        platform_events_repo.record_platform_event(
            db,
            PlatformEventAction.ACTION_BLOCK,
            platform_events_repo.SYSTEM,
            outcome=PlatformEventOutcome.DENIED,
            tenant_id=incident.tenant_id,
            target_id=incident.incident_id,
            details={"reason_code": blocked_by.value},
        )
    db.commit()
    # Core UPDATE는 세션이 든 객체를 갱신하지 않는다 — 발행에 실을 상태·시각을
    # 되읽는다(resolve_incident와 같은 자리)
    db.refresh(execution)
    db.refresh(incident)
    return ExecutionClosure(
        incident_id=incident_id,
        execution_id=execution_id,
        execution_status=execution.status,
        execution_updated_at=execution.updated_at,
        incident_status=incident.status,
        incident_updated_at=incident.updated_at,
    )


# --- 판정 불가 보류 (Issue #249) --------------------------------------------------
#
# AWS에 물어보지 못해 결론을 내지 못한 실행의 처분이다. 종료 판정의 보류
# (ExecutionJudgement)와 원복·해제 전 상태 대조의 보류(ExecutionRunOutcome)가 같은 자리로
# 온다 — 둘 다 "자산이 실패했다는 근거가 아니라 검증기가 실패했다"는 같은 사건이다.
#
#   ① 실패 1회를 **typed로 저장한다** — 사유 코드·횟수·처음/마지막 실패 시각
#      (action_executions.verification_*). 사람이 읽는 error_summary는 판정 근거가
#      아니며, 그 문자열을 해석하는 코드를 두지 않는다.
#   ② **다시 물으면 답이 바뀔 수 있는 사유만** 재시도한다(errors.RETRYABLE_REASON_CODES).
#      권한 거부·파라미터 오류는 몇 번을 물어도 같으므로 첫 실패에서 바로 보류한다.
#      재시도 횟수·간격은 설정값이다(VerificationRetryPolicy).
#   ③ 소진하면 **자동 원복하지 않고** 확정해 사람에게 넘긴다. ROLLBACK_INITIATED로
#      보내면 검증기의 실패가 자동 원복의 입력이 된다(PR #244 리뷰). 어느 상태로
#      확정할지는 _held_outcome이 가른다.
#   ④ 판정이 내려지면 기록을 지운다(close_execution). 보류는 "지금 확인하지 못했다"는
#      뜻이라 확인된 뒤에도 남으면 성공한 실행에 경고가 붙는다. 소진으로 확정한 기록만
#      남는다 — 관제자가 무엇을 확인해야 하는지가 거기 있다.


@dataclass(frozen=True)
class VerificationRetryPolicy:
    """판정 불가 재시도의 상한과 간격. 운영값의 원천은 설정이다(config.VERIFICATION_RETRY_*).

    max_attempts는 **실패를 몇 번까지 받아 주는가**다 — 첫 실패도 센다. 3이면 세 번째
    실패에서 보류로 확정한다. interval_seconds는 마지막 실패로부터 다음 질문까지의 최소
    간격이다 — 스캔 주기마다 되물으면 스로틀링 같은 일시 오류를 우리가 키운다.
    """

    max_attempts: int
    interval_seconds: int

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError("max_attempts는 1 이상이어야 합니다")
        if self.interval_seconds < 0:
            raise ValueError("interval_seconds는 0 이상이어야 합니다")

    @classmethod
    def from_settings(cls) -> VerificationRetryPolicy:
        settings = get_settings()
        return cls(
            max_attempts=settings.VERIFICATION_RETRY_MAX_ATTEMPTS,
            interval_seconds=settings.VERIFICATION_RETRY_INTERVAL_SECONDS,
        )

    def retry_due(self, execution: models.ActionExecution, now: datetime) -> bool:
        """지금 다시 물어도 되는가. 보류 기록이 없으면 늘 된다."""
        last = execution.verification_last_failed_at
        if execution.verification_attempts == 0 or last is None:
            return True
        return now >= last + timedelta(seconds=self.interval_seconds)


@dataclass(frozen=True)
class VerificationHold:
    """판정 불가 1회를 기록한 결과.

    held면 재시도를 멈추고 확정했다는 뜻이며 closure가 그 확정의 발행 재료다(commit 이후
    발행은 호출부 몫, realtime.py 규약). held가 아니면 실행은 IN_PROGRESS로 남고 간격이
    지난 뒤의 주기가 다시 묻는다.
    """

    reason_code: PrecheckReasonCode
    attempts: int
    held: bool
    closure: ExecutionClosure | None = None


def _held_outcome(
    db: Session,
    execution: models.ActionExecution,
    reason_code: PrecheckReasonCode,
    attempts: int,
) -> tuple[ExecutionStatus, str]:
    """재시도를 소진한 실행을 어느 종료 상태로, 어떤 사유로 확정할지.

    - **단계가 있는 원본은 UNVERIFIED다.** 자산이 이미 만져졌을 수 있는데(dispatcher
      회수 규약 "단계 1건 이상") 결과를 모른다. FAILED("변경 없이 실패")로 닫으면 관제자
      복구 목록이 닫혀 되돌릴 길이 사라지고, ROLLBACK_INITIATED로 닫으면 자동 원복이 돈다.
    - **롤백 자식은 FAILED다.** 자식은 SUCCESS|FAILED만 가질 수 있고(DB CheckConstraint
      rollback_child_status · SSOT §API 계약), 원본은 close_execution이 ROLLBACK_FAILED로
      함께 옮겨 수동 개입으로 넘긴다(ADR-0004 정책 ④). 원복의 원복은 없으므로(ADR-0008
      §6) 확인 불가를 따로 표시해 열어 줄 경로도 없다 — 무엇을 확인하지 못했는지는 자식의
      보류 기록이 말한다.
    - **단계가 없으면 FAILED다.** 원복·해제 전 상태 대조에서 멈춘 것이라 자산은 만져지지
      않았다 — 보류 결과에는 단계가 없다는 계약(ExecutionRunOutcome)이 그것을 보장한다.
    """
    code = reason_code.value
    has_steps = bool(executions_repo.list_steps(db, execution.execution_id))
    if not has_steps:
        return ExecutionStatus.FAILED, (
            f"{code}: 실행 전 상태 대조 불가 — AWS 조회 {attempts}회 실패로 시작하지"
            " 않았습니다(자산 변경 없음). 관제자 확인이 필요합니다"
        )
    if execution.parent_execution_id is not None:
        return ExecutionStatus.FAILED, (
            f"{code}: 원복 결과 확인 불가 — AWS 조회 {attempts}회 실패로 자동 판정을"
            " 멈췄습니다. 관제자 확인이 필요합니다"
        )
    return ExecutionStatus.UNVERIFIED, (
        f"{code}: 결과 확인 불가 — AWS 조회 {attempts}회 실패로 자동 판정을 멈췄습니다."
        " 자동 원복하지 않았으며 관제자 확인이 필요합니다"
    )


def record_verification_failure(
    db: Session,
    execution_id: str,
    *,
    reason_code: PrecheckReasonCode,
    policy: VerificationRetryPolicy,
    detail: str | None = None,
    now: datetime | None = None,
) -> VerificationHold | None:
    """AWS 조회 실패 1회를 typed로 기록하고, 재시도할지 보류로 확정할지 정한다. (Issue #249)

    None은 **다른 주체가 먼저 확정한 실행**이다. 판정은 잠금을 놓고 AWS를 기다리므로
    (dispatcher._judge_one) 그 사이 확정이 끼어들 수 있고, 그 판단을 덮어쓰지 않는다.

    보류로 확정하는 것도 close_execution이다 — 실행 종료와 Incident 전이를 한
    트랜잭션에 넣는 규약을 여기서도 따른다. 기록과 확정이 같은 트랜잭션이라, 소진한
    실행이 "횟수는 찼는데 확정되지 않은" 채로 남지 않는다.

    detail은 사람이 읽는 마지막 사유 한 줄이라 로그에만 싣는다.
    """
    failed_at = now or datetime.now(UTC)
    execution = executions_repo.lock_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        db.commit()  # 쓴 것은 없다 — 선점 잠금만 놓는다
        return None

    attempts = executions_repo.record_verification_failure(
        db, execution, reason_code=reason_code, failed_at=failed_at
    )
    if is_retryable(reason_code) and attempts < policy.max_attempts:
        db.commit()
        return VerificationHold(reason_code=reason_code, attempts=attempts, held=False)

    next_status, summary = _held_outcome(db, execution, reason_code, attempts)
    summary += _autoscaling_hold_context(db, execution)
    logger.critical(
        "verification_held",
        extra={
            "execution_id": execution_id,
            "runbook_id": execution.runbook_id.value,
            "reason_code": reason_code.value,
            "attempts": attempts,
            "next_status": next_status.value,
            "detail": (detail or "")[:256],
        },
    )
    closure = close_execution(
        db,
        execution_id,
        next_status=next_status,
        error_summary=summary[:1024],
        keep_verification_hold=True,
    )
    return VerificationHold(
        reason_code=reason_code, attempts=attempts, held=True, closure=closure
    )


# --- 자동 원복 (Issue #241) -------------------------------------------------------
#
# 자산 트랙의 마지막 칸이다. 2/2 Status Check가 실패·타임아웃으로 갈린 실행은
# ROLLBACK_INITIATED로 남는데(judge_rightsizing_boot), 그 상태는 "되돌려야 한다"는
# 표시일 뿐 되돌리는 주체가 아니었다. 여기가 그 주체다.
#
# 경로를 접수와 실행으로 가르는 것은 본편과 같다(reserve_execution ↔
# run_rightsizing_execution). 접수(initiate_auto_rollback)는 자식 실행 행을 남기는
# 데까지고, 가드레일 4단계와 AWS 변경은 실행(run_revert_size_execution)이 한다.
# 그렇게 나누는 이유가 **멱등**이다 — 자식 행의 존재 자체가 "이 원본의 자동 원복은
# 이미 시작됐다"는 관문이라(list_rollback_children), 가드레일이 거절해 자식이
# FAILED로 끝나도 다음 주기가 다시 발동하지 않는다(ADR-0004 정책 ④ 무재시도).


# 대상 기준으로 찾는 백업 종류 → 그 백업으로 되돌리는 런북. 되돌리는 실행은 쓴 레코드를
# 자기 행에 결속하므로(ADR-0008 §4), 그 런북의 SUCCESS가 결속한 레코드는 이미 쓰인
# 것이다(executions_repo.latest_backup_for_target의 consumed_by).
_BACKUP_CONSUMERS: dict[str, RunbookId] = {
    executor.BACKUP_NACL_RULE_INDEX: RunbookId.RUNBOOK_NACL_RESTORE,
}


def _latest_backup_record(
    db: Session, target_arn: str, backup_type: str, payload_match: dict | None
) -> models.BackupRecord | None:
    """대상 기준 백업 조회의 유일한 규칙 — 가드레일 ④와 실행이 같은 레코드를 고르게 한다.

    둘이 조회 조건을 따로 적으면 ④가 통과시킨 레코드와 실행이 지우는 근거가 갈린다.
    """
    return executions_repo.latest_backup_for_target(
        db,
        target_arn=target_arn,
        backup_type=backup_type,
        payload_match=dict(payload_match) if payload_match else None,
        consumed_by=_BACKUP_CONSUMERS.get(backup_type),
    )


def _backup_view(record: models.BackupRecord) -> executor.BackupRecordView:
    return executor.BackupRecordView(
        backup_record_id=record.backup_record_id,
        target_arn=record.target_arn,
        backup_type=record.backup_type,
        payload=record.payload or {},
    )


class _DbBackupRecordLoader:
    """executor.BackupRecordLoader의 DB 구현 — 세션 1개를 감싼 읽기 전용 조회.

    executor가 백업 조회를 주입받는 이유는 그쪽이 DB를 모르기 때문이고(ADR-0007 §1),
    그래서 배선은 이 계층 몫이다. 미배선은 FAIL이 아니라 RuntimeError라, 백업이
    필요한 런북의 precheck를 부르는 자리는 반드시 이것을 넘겨야 한다.
    """

    def __init__(self, db: Session) -> None:
        self._db = db

    def get(self, backup_record_id: str) -> executor.BackupRecordView | None:
        record = executions_repo.get_backup_record(self._db, backup_record_id)
        return None if record is None else _backup_view(record)

    def latest_for_target(
        self,
        target_arn: str,
        backup_type: str,
        payload_match: dict | None = None,
    ) -> executor.BackupRecordView | None:
        # backup_record_id를 파라미터로 받지 않는 런북은 NACL_RESTORE 하나다
        # (executor.RUNBOOK_SPECS). 0건이면 None — precheck가 "백업 레코드 없음"으로
        # 거절하며, 이것은 로더 미배선(RuntimeError)과 다른 결과다(ADR-0007 §1).
        record = _latest_backup_record(self._db, target_arn, backup_type, payload_match)
        return None if record is None else _backup_view(record)


def _backup_lookup_key(
    target_arn: str, backup_type: str, payload_match: dict | None
) -> tuple:
    return (target_arn, backup_type, frozenset((payload_match or {}).items()))


class _PrefetchedBackupLoader:
    """가드레일 ④가 **트랜잭션 밖에서** 읽는 백업 조회 — 미리 뽑아 둔 것만 돌려준다.

    후보 가드레일은 AWS 호출 동안 트랜잭션을 열지 않으려고 DB 없이 돈다
    (record_agent_analysis 절). ③이 쓰는 관리 자산을 미리 해석하는 것과 같은 이유로,
    ④가 읽을 백업도 가드레일 전에 조회해 둔다(_prefetch_candidate_backups).

    **미리 뽑지 않은 조회가 오면 None이 아니라 예외다.** None은 "백업 레코드 없음"
    거절이 되어 배선 누락이 판정으로 둔갑한다(ADR-0007 §1).

    **EC2_ISOLATE의 시스템 공급 값도 여기 싣는다**(isolation_parameters). 같은 이유 —
    ④는 트랜잭션 밖이라 자산 DB를 읽을 수 없고, 가드레일 전에 resolve_isolation_parameters로
    뽑아 둔 값만 쓴다. 백업과 한 객체에 두는 것은 _guard_candidate·_candidate_precheck의
    호출 모양(후보, 관리 자산, 미리 뽑은 조회)을 바꾸지 않기 위해서다.
    """

    def __init__(
        self,
        records: dict[tuple, executor.BackupRecordView | None],
        isolation: dict[str, IsolationParameters] | None = None,
    ) -> None:
        self._records = records
        self._isolation = dict(isolation or {})

    def isolation_parameters(self, target_arn: str) -> IsolationParameters:
        """가드레일 전에 뽑아 둔 격리 파라미터. 뽑지 않은 대상이면 배선 누락이라 예외다."""
        if target_arn not in self._isolation:
            raise RuntimeError(
                f"가드레일 전에 조회하지 않은 격리 파라미터입니다: {target_arn}"
            )
        return self._isolation[target_arn]

    def get(self, backup_record_id: str) -> executor.BackupRecordView | None:
        # backup_record_id를 받는 런북은 롤백 3종뿐이고 후보가 될 수 없다(ADR-0004 정책 ②)
        raise RuntimeError(
            "후보 가드레일은 backup_record_id로 백업을 조회하지 않습니다"
        )

    def latest_for_target(
        self,
        target_arn: str,
        backup_type: str,
        payload_match: dict | None = None,
    ) -> executor.BackupRecordView | None:
        key = _backup_lookup_key(target_arn, backup_type, payload_match)
        if key not in self._records:
            raise RuntimeError(
                f"가드레일 전에 조회하지 않은 백업입니다: {backup_type} · {target_arn}"
            )
        return self._records[key]


@dataclass(frozen=True)
class RollbackInitiation:
    """자동 원복 접수 1건의 결과.

    execution_id가 있으면 이번 호출이 자식을 만들었다는 뜻이다. skipped_reason은
    만들지 않은 이유이며, closure가 함께 있으면 그 자리에서 원본을 ROLLBACK_FAILED로
    확정했다는 뜻이다 — 되돌릴 근거가 없어 자동 원복을 시작조차 못 한 경우다.
    호출부는 그 closure로 발행한다(commit 이후 발행은 호출부 몫, realtime.py 규약).
    """

    execution_id: str | None = None
    skipped_reason: str | None = None
    closure: ExecutionClosure | None = None


def _rollback_evidence_ids(db: Session, origin: models.ActionExecution) -> list[str]:
    """원복 명령이 실을 근거 ID. 원본 조치가 선 근거를 그대로 잇는다.

    원복은 후보가 아니라 근거를 새로 만들지 않는다(ADR-0004 정책 ②). 그래서 "왜
    되돌리는가"의 좌표는 원본 조치가 딛고 선 근거이며, 없으면 인시던트에 고정된
    근거에서 가장 먼저 수집된 것을 쓴다.
    """
    if origin.candidate_id is not None:
        candidate = incidents_repo.get_candidate(db, origin.candidate_id)
        if candidate is not None:
            try:
                return list(mappers.to_candidate_data(candidate).evidence_ids)
            except ValidationError:
                logger.warning(
                    "candidate_contract_invalid",
                    extra={"candidate_id": origin.candidate_id},
                )
    fixed = incidents_repo.list_evidence(db, origin.incident_id)
    return [row.evidence_id for row in fixed[:1]]


def initiate_auto_rollback(db: Session, origin_execution_id: str) -> RollbackInitiation:
    """ROLLBACK_INITIATED 원본에 자동 원복 자식을 접수한다. (Issue #241)

    **원본당 1회다.** 관문은 자식의 존재이며(list_rollback_children), 관제자 복구
    접수가 쓰는 것과 같은 관문이다(_recoverable_origin) — 두 경로가 같은 원본에
    두 개의 원복을 만들지 않는다.

    되돌릴 근거가 없으면 자식을 만들지 않고 원본을 ROLLBACK_FAILED로 확정한다.
    백업 레코드가 없다는 것은 원복 값이 어디에도 없다는 뜻이라(ADR-0008 §1 ④
    "백업이 없으면 원복을 시작하지 않는다" — 현물 조회로 값을 추정하지 않는다),
    다시 시도해도 답이 같다. ROLLBACK_INITIATED로 남겨 두면 매 주기 같은 자리에서
    실패하면서 인시던트가 영원히 진행 중으로 남는다.

    **가드레일은 여기서 부르지 않는다.** 접수는 실행 행을 남기는 데까지이고, 4단계
    통과는 AWS 변경 직전인 run_revert_size_execution이 한다 — 그 순서라야 자식 행이
    멱등 관문 노릇을 해서 거절된 원복이 다음 주기에 다시 발동하지 않는다.
    """
    origin = executions_repo.lock_execution(db, origin_execution_id)
    if origin is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {origin_execution_id}")
    if origin.status is not ExecutionStatus.ROLLBACK_INITIATED:
        return RollbackInitiation(skipped_reason="자동 원복 대상 상태가 아닙니다")
    if executions_repo.list_rollback_children(db, origin.execution_id):
        return RollbackInitiation(skipped_reason="복구가 이미 접수돼 있습니다")

    rollback_id = ROLLBACK_RUNBOOK_BY_MAIN_ID.get(origin.runbook_id.value)
    if rollback_id is None:
        # 등록 롤백이 없는 런북이다 — 미구현을 실패로 바꾸지 않는 규약대로 남긴다
        return RollbackInitiation(skipped_reason="등록된 롤백 런북이 없습니다")

    record = (
        executions_repo.get_backup_record(db, origin.backup_record_id)
        if origin.backup_record_id is not None
        else None
    )
    if record is None:
        return _abandon_auto_rollback(
            db, origin, detail="자동 원복 불가: 백업 레코드가 없어 되돌릴 값이 없습니다"
        )
    evidence_ids = _rollback_evidence_ids(db, origin)
    if not evidence_ids:
        return _abandon_auto_rollback(
            db, origin, detail="자동 원복 불가: 원복 명령에 실을 근거 ID가 없습니다"
        )

    child = executions_repo.create_execution(
        db,
        incident_id=origin.incident_id,
        runbook_id=RunbookId(rollback_id),
        target_arn=origin.target_arn,
        trigger_source=TriggerSource.AUTO_ON_FAILURE,
        parent_execution_id=origin.execution_id,
        # 실제로 로드한 백업을 자기 행에 결속한다(ADR-0008 §4 보강) — 원천이 하나라는
        # 정책은 어느 레코드에서 왔는지가 기록에 남을 때만 사후에 검증된다
        backup_record_id=record.backup_record_id,
    )
    audit_repo.record_execution_started(db, child, audit_repo.SYSTEM)
    # 원복의 발동이다. 원복의 결과는 자식이 확정될 때 close_execution 이 남긴다(#589)
    platform_events_repo.record_platform_event(
        db,
        PlatformEventAction.ACTION_AUTO_TRIGGER,
        platform_events_repo.SYSTEM,
        tenant_id=child.tenant_id,
        target_id=child.execution_id,
    )
    db.commit()
    logger.info(
        "auto_rollback_initiated",
        extra={
            "execution_id": child.execution_id,
            "parent_execution_id": origin.execution_id,
            "runbook_id": rollback_id,
        },
    )
    return RollbackInitiation(execution_id=child.execution_id)


def _abandon_auto_rollback(
    db: Session, origin: models.ActionExecution, *, detail: str
) -> RollbackInitiation:
    """자동 원복을 시작조차 못 한다 — 원본을 ROLLBACK_FAILED로 확정하고 CRITICAL.

    Incident 전이까지 close_execution에 맡긴다. 실행만 옮기면 "ACTION_IN_PROGRESS인데
    진행 중 실행이 없는" 조합이 생겨 상세 조회가 500이 된다.
    """
    logger.critical(
        "auto_rollback_abandoned",
        extra={"execution_id": origin.execution_id, "detail": detail},
    )
    closure = close_execution(
        db,
        origin.execution_id,
        next_status=ExecutionStatus.ROLLBACK_FAILED,
        error_summary=detail[:1024],
    )
    return RollbackInitiation(skipped_reason=detail, closure=closure)


def _revert_command_payload(
    execution: models.ActionExecution,
    record: models.BackupRecord,
    evidence_ids: list[str],
    instance_id: str,
) -> dict:
    """가드레일 ①에 넘길 원복 실행 명령.

    **원복 값은 여기 실리지 않는다.** 되돌릴 타입은 백업 레코드가 갖고 있고 명령이
    나르는 것은 그 레코드를 가리키는 backup_record_id뿐이다 — 파라미터에 원복 값이
    실려 오면 요청 페이로드가 제2의 원천이 된다(ADR-0008 §4). ④ precheck가
    backup_record_id로 레코드를 다시 읽어 종류·대상까지 대조한다.
    """
    return {
        "runbook_id": execution.runbook_id.value,
        "target_arn": execution.target_arn,
        "parameters": {
            "instance_id": instance_id,
            "backup_record_id": record.backup_record_id,
            "evidence_id": evidence_ids[0],
        },
        "evidence_ids": evidence_ids,
    }


def _run_rollback_guardrails(
    db: Session, execution: models.ActionExecution, command_payload: dict
) -> _RollbackGuardrail:
    """원복 실행 명령을 4단계 가드레일에 통과시키고 그 판정을 저장한다.

    롤백도 본편과 동일하게 네 단계를 전부 지난다(ADR-0004 정책 ①). 시스템이 시작한
    실행이라 payload에 LLM 저작 문자열이 없더라도 우회하지 않는다 — "AWS를 건드리는
    모든 실행은 가드레일을 통과한다"가 예외를 갖는 순간 그 문장을 근거로 쓸 수 없다.

    판정 결과는 저장한다. 거절이 로그로만 남으면 관제 화면에서 "왜 원복이 멈췄는가"를
    답할 자리가 없다.

    ③ · ④ 는 원복 실행 행의 소유 테넌트로 본다(#533 E) — 자동 원복 자식은 원본과 같은 인시던트의
    소유를 물려받는다(executions_repo.create_execution).
    """
    request = GuardrailValidationRequest(
        validation_context=GuardrailValidationContext.ROLLBACK_EXECUTION,
        execution_id=execution.execution_id,
        command_payload=command_payload,
    )
    loader = _DbBackupRecordLoader(db)
    owner = tenant_access_for(db, execution.tenant_id)
    # ④의 DryRun 미적용(정상 반환)은 사유 코드가 조회 실패와 같다 — 같은 스레드에서 그 사건을
    # 따로 센다. 재평가 여부를 가르는 입력이다(_guardrail_transient_code)
    with watch_dry_run_protocol() as dry_run_watch, tenant_scope(owner):
        outcome = guardrails.run_guardrail_validation(
            request,
            is_managed_arn=lambda arn: (
                assets_repo.get_asset_by_arn(db, arn) is not None
                and in_owner_account(owner, arn)
            ),
            # 롤백 3종은 전부 백업 레코드를 읽는다 — 미배선이면 FAIL이 아니라 RuntimeError다
            precheck=lambda command: executor.precheck(
                command.runbook_id,
                command.target_arn,
                command.parameters,
                backup_loader=loader,
            ),
        )
    guardrails_repo.add_evaluation(
        db,
        validation_context=GuardrailValidationContext.ROLLBACK_EXECUTION,
        result=outcome.result,
        execution_id=execution.execution_id,
        validated_command=command_payload if outcome.command is not None else None,
    )
    guardrail = _RollbackGuardrail(outcome=outcome, dry_run_not_applied=dry_run_watch.violated)
    # 판정 불가(보류 · 재평가)는 거절이 아니다 — 확정 거절만 판정과 같은 트랜잭션에 남긴다(#589)
    if guardrail.command is None and _guardrail_transient_code(guardrail) is None:
        _record_guardrail_block(db, execution.incident_id, execution.tenant_id, guardrail.result)
    db.commit()
    return guardrail


@dataclass(frozen=True)
class _RollbackGuardrail:
    """원복 가드레일 1회의 결과와, ④에서 DryRun이 적용되지 않은 사건이 있었는지."""

    outcome: guardrails.GuardrailOutcome
    dry_run_not_applied: bool

    @property
    def command(self):
        return self.outcome.command

    @property
    def result(self) -> GuardrailValidationResult:
        return self.outcome.result


def _guardrail_failed_step(result: GuardrailValidationResult):
    return next((s for s in result.steps if s.step == result.failed_step), None)


def _guardrail_rejection_summary(result: GuardrailValidationResult) -> str:
    """거절 한 줄 — 어느 단계에서 어떤 사유로 막혔는지를 앞에 세운다."""
    failed = _guardrail_failed_step(result)
    code = (
        failed.reason_code.value
        if failed is not None and failed.reason_code is not None
        else "UNKNOWN"
    )
    step = result.failed_step.value if result.failed_step is not None else "UNKNOWN"
    return f"가드레일 거절({step}/{code})"


def _guardrail_transient_code(
    guardrail: _RollbackGuardrail,
) -> PrecheckReasonCode | None:
    """④ DryRun이 **판정하지 못한** 것인가 — 그렇다면 다시 물을 사유 코드, 아니면 None.

    가드레일 FAIL에는 두 종류가 있다(Issue #434 1-2). ①~③과 ④의 권한 거부·파라미터
    오류·대상 없음·상태 이상은 AWS 또는 계약이 **답한** 거절이라 다시 물어도 같다 —
    ADR-0004 정책 ④대로 자동 재시도 없이 CRITICAL·수동 개입이다. 반면 ④가 스로틀링·5xx·
    엔드포인트 접속 실패로 끝난 것은 거절이 아니라 **답을 듣지 못한 것**이다
    (errors.RETRYABLE_REASON_CODES — PRECHECK_AWS_ERROR 하나). 원복은 원본당 한 번이고
    원복 실패는 복구 가능 상태가 아니므로, 이것을 거절과 같이 확정하면 스로틀링 한 번에
    자동·관제자 원복이 모두 닫힌 채 자산이 바뀐 상태로 남는다.

    판정하지 못한 원복은 아직 자산을 만지지 않았고 단계도 없다 — 같은 함수 안의 상태
    대조 조회 실패와 같은 사건이라 같은 처분을 받는다: 보류(deferred)로 돌려
    record_verification_failure의 상한·간격(#249) 안에서 처음부터 다시 평가하고, 소진하면
    자식 FAILED·원본 ROLLBACK_FAILED로 사람에게 넘긴다(ADR-0004 정책 ④의 처분 그대로).
    **실패한 원복의 재실행이 아니다** — 단계가 남은 원복은 재평가 대상이 아니라 종료
    판정 대상이다(ADR-0008 §7).

    **같은 코드라도 DryRun 미적용(정상 반환)은 재평가하지 않는다.** ADR-0007 §2는 플래그가
    무시된 경우도 PRECHECK_AWS_ERROR로 적는데, 그때는 자원이 실제로 바뀌었을 수 있어
    "아직 만지지 않았다"는 전제가 서지 않는다 — 재평가가 두 번째 실제 실행이 된다. 그
    사건은 errors.watch_dry_run_protocol이 따로 세고, 있었으면 거절과 같이 CRITICAL·수동
    개입으로 간다.
    """
    if guardrail.dry_run_not_applied:
        return None
    result = guardrail.result
    if result.failed_step is not GuardrailStep.AWS_DRY_RUN:
        return None
    failed = _guardrail_failed_step(result)
    if failed is None or not isinstance(failed.reason_code, PrecheckReasonCode):
        return None
    return failed.reason_code if is_retryable(failed.reason_code) else None


def _rollback_guardrail_outcome(
    execution_id: str,
    origin_execution_id: str,
    guardrail: _RollbackGuardrail,
    *,
    event: str,
) -> ExecutionRunOutcome:
    """가드레일 FAIL 1건의 실행 결과 — 판정 불가면 보류, 거절이면 실패(CRITICAL)."""
    result = guardrail.result
    failed_step = result.failed_step.value if result.failed_step is not None else None
    transient = _guardrail_transient_code(guardrail)
    if transient is not None:
        detail = f"가드레일 ④ 판정 불가로 원복 보류({transient.value})"
        logger.warning(
            f"{event}_deferred",
            extra={
                "execution_id": execution_id,
                "parent_execution_id": origin_execution_id,
                "failed_step": failed_step,
                "reason_code": transient.value,
            },
        )
        return ExecutionRunOutcome(
            succeeded=False,
            reason_code=transient,
            error_summary=detail,
            deferred=True,
        )
    detail = _guardrail_rejection_summary(result)
    logger.critical(
        event,
        extra={
            "execution_id": execution_id,
            "parent_execution_id": origin_execution_id,
            "failed_step": failed_step,
        },
    )
    return _run_failed(PrecheckReasonCode.PRECHECK_INVALID_STATE, detail)


def run_revert_size_execution(db: Session, execution_id: str) -> ExecutionRunOutcome:
    """`RUNBOOK_EC2_REVERT_SIZE` 실행 — 백업 로드 → 가드레일 4단계 → 원복. (Issue #241)

    순서가 계약이다. **가드레일 4단계가 AWS 변경보다 먼저 끝난다**(ADR-0004 정책 ①).
    거절이면 자산을 만지지 않고 실패로 돌아가며 **자동 재시도는 없다**(정책 ④) —
    자식 실행 행이 이미 있어 다음 주기의 발동이 멱등 관문에 걸리기 때문이다
    (initiate_auto_rollback). 남는 처분은 CRITICAL 알림과 수동 개입이다. 거절이 아니라
    ④가 **판정하지 못한** 경우(스로틀링·5xx)는 보류다 — 상태 대조 조회 실패와 같은
    처분으로 재평가하고 소진하면 같은 수동 개입으로 간다(_guardrail_transient_code).

    **원복 값은 백업 레코드에서만 온다**(ADR-0004 정책 ③). 이 함수가 읽는 것은 자기
    행에 결속된 backup_record_id 하나이고 요청 페이로드도 후보도 보지 않는다. 원본
    실행에서 읽는 값은 하나뿐인데, 그것은 되돌릴 값이 아니라 제3자 변경을 가리기 위한
    대조 축이다(ADR-0008 §3-2).

    종료 상태도 Incident 전이도 여기서 하지 않는다 — run_rightsizing_execution과 같은
    이유다(확정은 close_execution 한 트랜잭션).
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_EC2_REVERT_SIZE:
        # 배선 오류다 — 런북마다 단계와 되돌릴 축이 다르다
        raise ValueError(f"REVERT_SIZE 실행이 아닙니다: {execution.runbook_id.value}")
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")
    if execution.parent_execution_id is None:
        # 원복은 언제나 되돌릴 원본을 가리킨다 — 원본 없이는 대조 축을 알 수 없다
        raise ValueError(f"원본을 가리키지 않는 원복 실행입니다: {execution_id}")

    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "instance":
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            f"인스턴스 ARN이 아닙니다: {execution.target_arn}",
        )

    record = (
        executions_repo.get_backup_record(db, execution.backup_record_id)
        if execution.backup_record_id is not None
        else None
    )
    if record is None:
        return _run_failed(
            PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND,
            "원복 근거 없음: 결속된 백업 레코드를 찾을 수 없습니다",
        )

    origin = executions_repo.get_execution(db, execution.parent_execution_id)
    if origin is None:
        raise ValueError(f"원본 실행이 없습니다: {execution.parent_execution_id}")
    applied_type = _rightsizing_target_type(db, origin)
    if applied_type is None:
        # 원본이 무엇으로 바꿨는지 모르면 §3-2의 ②와 ③을 가를 수 없다. 모르는 채로
        # 되돌리면 제3자 변경을 덮어쓸 수 있으므로 시작하지 않는다.
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            "상태 대조 불가: 원본 조치가 적용한 instance_type을 알 수 없습니다",
        )

    evidence_ids = _rollback_evidence_ids(db, origin)
    if not evidence_ids:
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            "원복 명령에 실을 근거 ID가 없습니다",
        )

    payload = _revert_command_payload(
        execution, record, evidence_ids, target.resource_id
    )
    guardrail = _run_rollback_guardrails(db, execution, payload)
    if guardrail.command is None:
        return _rollback_guardrail_outcome(
            execution_id,
            origin.execution_id,
            guardrail,
            event="auto_rollback_guardrail_rejected",
        )

    spec = InstanceSpecBackup.model_validate(record.payload or {})
    outcome = executor.execute_revert_size(
        execution.target_arn,
        restore_instance_type=spec.instance_type,
        applied_instance_type=applied_type,
        restore_state=spec.state,
        record_step=_step_recorder(db, execution_id),
    )
    if outcome.deferred:
        return ExecutionRunOutcome(
            succeeded=False,
            reason_code=outcome.reason_code,
            error_summary=outcome.error_summary,
            deferred=True,
        )
    if not outcome.succeeded:
        return _run_failed(outcome.reason_code, outcome.error_summary, outcome.steps)
    return ExecutionRunOutcome(succeeded=True, steps=outcome.steps)


def judge_revert_size(db: Session, execution_id: str) -> ExecutionJudgement:
    """단계를 남긴 채 IN_PROGRESS인 원복 실행 1건의 종료 판정. (Issue #241, ADR-0008 §6)

    여기로 오는 것은 **실행 도중 프로세스가 끊긴 원복**뿐이다. 정상 경로는 실행이
    끝난 그 주기에 dispatcher가 확정한다. 자동 재시도를 하지 않는다는 것이 종료
    판정을 하지 않는다는 뜻은 아니므로(ADR-0008 §6) 판정 주체를 runner와 짝으로 둔다 —
    짝이 어긋나면 중단된 자식이 재실행도 종료도 되지 않고 IN_PROGRESS에 남는다.

    **성공의 경계는 실자산이다.** 원복이 끝났는지는 단계 기록이 아니라 지금 인스턴스
    타입이 백업 값인지가 답한다 — 끊긴 지점이 어디든 그 답은 같다. 2/2 Status Check는
    여기서 묻지 않는다: 부팅이 또 실패해도 원복의 원복은 없어 판정을 바꾸지 못한다.

    조회하지 못하면 확정하지 않고 보류한다 — judge_rightsizing_boot이 probe_failed를
    다루는 것과 같은 이유이며, 보류의 재시도·소진은 record_verification_failure가
    처분한다(Issue #249).
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_EC2_REVERT_SIZE:
        raise ValueError(f"REVERT_SIZE 실행이 아닙니다: {execution.runbook_id.value}")
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    record = (
        executions_repo.get_backup_record(db, execution.backup_record_id)
        if execution.backup_record_id is not None
        else None
    )
    if record is None:
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary="원복 판정 불가: 결속된 백업 레코드를 찾을 수 없습니다",
        )
    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "instance":
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=f"인스턴스 ARN이 아닙니다: {execution.target_arn}",
        )

    spec = InstanceSpecBackup.model_validate(record.payload or {})
    restored = spec.instance_type
    current, state, code = executor.current_instance_type_and_state(
        target.resource_id, target.region
    )
    if code is not None and code is not PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND:
        # 자산 상태를 본 적이 없다 — 확정하면 검증기의 실패가 원복의 실패로 저장된다
        return ExecutionJudgement(
            defer_code=code,
            defer_reason=f"{code.value}: 원복 대상 상태 조회 실패로 판정 보류",
        )
    if current == restored:
        # 타입은 되돌아왔다. 그것만으로 성공이라 하면 **정지 → 타입 원복 → [중단]**
        # 으로 끊긴 원복이 성공으로 확정된다 — 실행 절차의 마지막 칸이 기동이므로
        # (executor.execute_revert_size의 STEP_START_INSTANCE) 그 앞에서 끊기면
        # 인스턴스는 멈춘 채 남는다. 자식이 SUCCESS면 원본까지 ROLLED_BACK으로 닫혀
        # 인시던트가 내려가고, 멈춘 자산을 다시 볼 자리가 사라진다.
        #
        # 되돌려야 할 상태는 백업 레코드의 state다(ADR-0008 §4) — 조치 이전에 멈춰
        # 있던 인스턴스는 멈춰 있는 것이 원복의 완료다. 판정 함수는 실행의 ①분기와
        # 같은 것이다(executor.revert_restart_outstanding, Issue #434 1-1) — 정상 경로와
        # 끊긴 경로가 같은 관찰에서 다른 답을 내지 않게 한다.
        if not executor.revert_restart_outstanding(spec.state, state):
            return ExecutionJudgement(next_status=ExecutionStatus.SUCCESS)
        detail = (
            f"원복 미완 — 타입은 {restored}로 되돌렸으나 조치 이전 running이던"
            f" 인스턴스가 {state or '알 수 없음'} 상태입니다."
            " 자동 재시도 없이 수동 개입으로 전환합니다"
        )
        logger.critical(
            "revert_size_not_restarted",
            extra={
                "execution_id": execution_id,
                "instance_state": state,
                "restore_state": spec.state,
                "restore_instance_type": restored,
            },
        )
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED, error_summary=detail[:1024]
        )

    detail = (
        f"원복 미완 — 현재 {current or '알 수 없음'}, 백업 {restored}."
        " 자동 재시도 없이 수동 개입으로 전환합니다"
    )
    logger.critical(
        "revert_size_incomplete",
        extra={
            "execution_id": execution_id,
            "current_instance_type": current,
            "restore_instance_type": restored,
        },
    )
    return ExecutionJudgement(
        next_status=ExecutionStatus.FAILED, error_summary=detail[:1024]
    )


# --- SG 원복 (Issue #368) ---------------------------------------------------------


def _sg_recreate_command_payload(
    execution: models.ActionExecution,
    record: models.BackupRecord,
    evidence_ids: list[str],
) -> dict:
    """가드레일 ①에 넘길 SG 원복 실행 명령.

    `_revert_command_payload`와 같은 규약이되 **자원 ID를 싣지 않는다.** 복원 대상은
    백업 레코드가 가리키고 `SgRecreateParameters`에는 자원 ID 자리가 없다 — 원본 SG는
    이미 지워졌고, 재생성 SG의 ID는 AWS가 실행 중에 발급하므로 명령이 나를 수 있는
    값이 아니다. ④ precheck가 backup_record_id로 레코드를 다시 읽어 종류·대상까지
    대조한다.
    """
    return {
        "runbook_id": execution.runbook_id.value,
        "target_arn": execution.target_arn,
        "parameters": {
            "backup_record_id": record.backup_record_id,
            "evidence_id": evidence_ids[0],
        },
        "evidence_ids": evidence_ids,
    }


def run_sg_recreate_execution(db: Session, execution_id: str) -> ExecutionRunOutcome:
    """`RUNBOOK_SG_RECREATE` 실행 — 백업 로드 → 가드레일 4단계 → 재생성. (Issue #368)

    순서가 계약이다. **가드레일 4단계가 AWS 변경보다 먼저 끝난다**(ADR-0004 정책 ①).
    거절이면 자산을 만지지 않고 실패로 돌아가며 자동 재시도는 없다(정책 ④).

    **원복 값은 백업 레코드에서만 온다**(정책 ③). 이 함수가 읽는 것은 자기 행에 결속된
    backup_record_id 하나이고 요청 페이로드도 후보도 보지 않는다 —
    run_revert_size_execution과 같다.

    `REVERT_SIZE`와 **다른 점이 둘**이다.

      ① 이 원복은 `HUMAN_ONLY`다(ADR-0004 결정 표 · schemas.runbooks.
         APPROVAL_MODE_BY_ROLLBACK_ID). 그래서 여기로 오는 실행은 **관제자가 누른 것**
         뿐이고, 시스템 자동 발동은 애초에 열려 있지 않다(dispatcher.
         _AUTO_ROLLBACK_ON_ASSET_CHANGE가 이 짝을 갖지 않는다).
      ② 원본이 적용한 값을 읽지 않는다. `REVERT_SIZE`는 제3자 변경을 가리려고 원본의
         목표 타입을 대조 축으로 읽지만(ADR-0008 §3-2), 삭제된 SG에는 대조할 현물이
         없다 — 원본이 지웠다는 사실 자체가 대조 결과다.

    종료 상태도 Incident 전이도 여기서 하지 않는다 — 확정은 close_execution 하나가 한다.
    자식이 FAILED로 닫히면 원본이 ROLLBACK_FAILED로 확정된다(_settle_rollback_origin).
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_SG_RECREATE:
        # 배선 오류다 — 런북마다 단계와 되돌릴 축이 다르다
        raise ValueError(f"SG_RECREATE 실행이 아닙니다: {execution.runbook_id.value}")
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")
    if execution.parent_execution_id is None:
        # 원복은 언제나 되돌릴 원본을 가리킨다 — 근거 ID를 그 원본에서 잇는다
        raise ValueError(f"원본을 가리키지 않는 원복 실행입니다: {execution_id}")

    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "security-group":
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            f"보안 그룹 ARN이 아닙니다: {execution.target_arn}",
        )

    record = (
        executions_repo.get_backup_record(db, execution.backup_record_id)
        if execution.backup_record_id is not None
        else None
    )
    if record is None:
        return _run_failed(
            PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND,
            "원복 근거 없음: 결속된 백업 레코드를 찾을 수 없습니다",
        )
    if record.backup_type != executor.BACKUP_SG_FULL_RULES:
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            f"백업 레코드 종류 불일치: {record.backup_type}",
        )
    restored = executor.sg_full_rules_backup(record.payload)
    if restored is None:
        # 계약을 벗어난 payload로 재생성하면 이름도 규칙도 원본과 다른 SG가 선다.
        # 그것은 원복이 아니라 새 조치다 — 시작하지 않는다(ADR-0008 §5)
        logger.critical(
            "sg_backup_payload_invalid",
            extra={
                "execution_id": execution_id,
                "backup_record_id": record.backup_record_id,
            },
        )
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            "원복 근거 없음: 백업 payload가 SG 복원 계약을 벗어났습니다",
        )

    origin = executions_repo.get_execution(db, execution.parent_execution_id)
    if origin is None:
        raise ValueError(f"원본 실행이 없습니다: {execution.parent_execution_id}")
    evidence_ids = _rollback_evidence_ids(db, origin)
    if not evidence_ids:
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            "원복 명령에 실을 근거 ID가 없습니다",
        )

    payload = _sg_recreate_command_payload(execution, record, evidence_ids)
    guardrail = _run_rollback_guardrails(db, execution, payload)
    if guardrail.command is None:
        return _rollback_guardrail_outcome(
            execution_id,
            origin.execution_id,
            guardrail,
            event="sg_recreate_guardrail_rejected",
        )

    outcome = executor.execute_sg_recreate(
        execution.target_arn,
        backup=restored,
        record_step=_step_recorder(db, execution_id),
    )
    if not outcome.succeeded:
        return _run_failed(outcome.reason_code, outcome.error_summary, outcome.steps)
    return ExecutionRunOutcome(succeeded=True, steps=outcome.steps)


def judge_sg_recreate(db: Session, execution_id: str) -> ExecutionJudgement:
    """단계를 남긴 채 IN_PROGRESS인 SG 원복 실행 1건의 종료 판정. (Issue #368, ADR-0008 §6)

    여기로 오는 것은 **실행 도중 끊긴 원복**뿐이다. 정상 경로는 실행이 끝난 그 주기에
    dispatcher가 확정한다. 자동 재시도를 하지 않는다는 것이 종료 판정을 하지 않는다는
    뜻은 아니므로(ADR-0008 §6) 판정 주체를 runner와 짝으로 둔다.

    **재생성 SG는 백업의 `group_name` + `vpc_id`로 찾는다.** 새 ID로 찾을 수 없기
    때문이다 — 생성 직후 끊기면 AWS가 발급한 ID가 어디에도 기록되지 않는다. VPC 안에서
    보안 그룹 이름은 유일하므로 이 둘이면 하나로 좁혀진다(executor.security_group_by_name).
    그 조회는 **이름이 글자 그대로 같은 SG만** 돌려준다 — 이름에 쓸 수 있는 `*`가 필터에서
    와일드카드로 풀려 유사 이름의 다른 SG가 잡히면, 복원된 것이 없어도 여기서 SUCCESS가
    나고 원본까지 ROLLED_BACK으로 닫힌다(PR #399 리뷰).

    **성공의 경계는 "규칙까지 백업과 같다"** 이다. 그룹이 섰다는 것만으로 성공이라 하면
    **생성 → [중단]** 으로 끊긴 원복이 성공으로 확정되고, 그때 남는 것은 규칙이 하나도
    없는 빈 SG이거나 전체 허용 egress만 달린 SG다 — 둘 다 원본이 아니다. 자식이
    SUCCESS면 원본까지 ROLLED_BACK으로 닫혀 인시던트가 내려가고, 절반만 선 SG를 다시
    볼 자리가 사라진다(judge_revert_size가 "타입은 돌아왔으나 멈춰 있다"를 가르는 것과
    같은 이유).

    규칙 대조는 **자기 참조를 새 ID로 바꾼 뒤** 한다 — 실행이 그렇게 주입했으므로
    (executor._rebind_self_reference) 바꾸지 않고 대조하면 정상 복원이 불일치로 읽힌다.

    **원복의 원복은 없다**(ADR-0008 §6). 미완이면 FAILED로 두고 사람에게 넘기며, 그
    확정이 원본을 ROLLBACK_FAILED로 옮긴다(_settle_rollback_origin).

    조회하지 못하면 확정하지 않고 보류한다(Issue #249).
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_SG_RECREATE:
        raise ValueError(f"SG_RECREATE 실행이 아닙니다: {execution.runbook_id.value}")
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    record = (
        executions_repo.get_backup_record(db, execution.backup_record_id)
        if execution.backup_record_id is not None
        else None
    )
    if record is None:
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary="원복 판정 불가: 결속된 백업 레코드를 찾을 수 없습니다",
        )
    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "security-group":
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=f"보안 그룹 ARN이 아닙니다: {execution.target_arn}",
        )
    expected = executor.sg_full_rules_backup(record.payload)
    if expected is None:
        logger.critical(
            "sg_backup_payload_invalid",
            extra={
                "execution_id": execution_id,
                "backup_record_id": record.backup_record_id,
            },
        )
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary="원복 판정 불가: 백업 payload가 SG 복원 계약을 벗어났습니다",
        )

    group, code = executor.security_group_by_name(
        expected.group_name, expected.vpc_id, target.region
    )
    if code is not None:
        # 자산 상태를 본 적이 없다 — 확정하면 검증기의 실패가 원복의 실패로 저장된다
        return ExecutionJudgement(
            defer_code=code,
            defer_reason=f"{code.value}: 재생성 보안 그룹 조회 실패로 판정 보류",
        )
    if group is None:
        logger.critical(
            "sg_recreate_incomplete",
            extra={"execution_id": execution_id, "group_name": expected.group_name},
        )
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=(
                f"원복 미완 — 보안 그룹 {expected.group_name}이 재생성되지 않았습니다."
                " 자동 재시도 없이 수동 개입으로 전환합니다"
            ),
        )

    new_group_id = str(group.get("GroupId") or "")
    rebound = {
        "IpPermissions": executor.rebind_self_reference(
            expected.ingress_permissions,
            original_group_id=expected.group_id,
            new_group_id=new_group_id,
        ),
        "IpPermissionsEgress": executor.rebind_self_reference(
            expected.egress_permissions,
            original_group_id=expected.group_id,
            new_group_id=new_group_id,
        ),
    }
    mismatched = [
        label
        for key, label in (
            ("IpPermissions", "인바운드"),
            ("IpPermissionsEgress", "아웃바운드"),
        )
        if not executor.sg_permissions_match(group.get(key), rebound[key])
    ]
    if mismatched:
        logger.critical(
            "sg_recreate_rules_incomplete",
            extra={
                "execution_id": execution_id,
                "group_id": new_group_id,
                "mismatched": ",".join(mismatched),
            },
        )
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=(
                f"원복 미완 — 재생성 SG {new_group_id}의 {' · '.join(mismatched)} 규칙이"
                " 백업과 다릅니다. 자동 재시도 없이 수동 개입으로 전환합니다"
            ),
        )
    logger.info(
        "sg_recreate_verified",
        extra={
            "execution_id": execution_id,
            "original_group_id": expected.group_id,
            "new_group_id": new_group_id,
        },
    )
    return ExecutionJudgement(next_status=ExecutionStatus.SUCCESS)


# --- 격리 해제 (MVP 체크리스트 §2-1 B3) ----------------------------------------------


def run_ec2_unisolate_execution(db: Session, execution_id: str) -> ExecutionRunOutcome:
    """`RUNBOOK_EC2_UNISOLATE` 실행 — 백업 로드 → 가드레일 4단계 → ENI SG 복원·TG 재등록.

    순서가 계약이다. **가드레일 4단계가 AWS 변경보다 먼저 끝난다**(ADR-0004 정책 ①).
    거절이면 자산을 만지지 않고 실패로 돌아가며 자동 재시도는 없다(정책 ④).

    **원복 값은 백업 레코드에서만 온다**(정책 ③). 이 함수가 읽는 것은 자기 행에 결속된
    backup_record_id 하나다 — 관제자 접수가 원본의 레코드를 결속해 둔다
    (_recovery_backup_record_id). 요청 페이로드도 후보도 보지 않는다.

    이 원복은 `HUMAN_ONLY`다(ADR-0004 결정 표). 여기로 오는 실행은 관제자가 [원클릭 해제]를
    누른 것뿐이며, 시스템 자동 발동은 열려 있지 않다(dispatcher._AUTO_ROLLBACK_ON_ASSET_CHANGE
    밖) — run_sg_recreate_execution과 같은 갈래다.

    종료 상태도 Incident 전이도 여기서 하지 않는다 — 확정은 close_execution 하나가 한다.
    자식이 FAILED로 닫히면 원본이 ROLLBACK_FAILED로 확정된다(_settle_rollback_origin).
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_EC2_UNISOLATE:
        raise ValueError(f"EC2_UNISOLATE 실행이 아닙니다: {execution.runbook_id.value}")
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")
    if execution.parent_execution_id is None:
        # 원복은 언제나 되돌릴 원본을 가리킨다 — 근거 ID를 그 원본에서 잇는다
        raise ValueError(f"원본을 가리키지 않는 원복 실행입니다: {execution_id}")

    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "instance":
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            f"인스턴스 ARN이 아닙니다: {execution.target_arn}",
        )

    record = (
        executions_repo.get_backup_record(db, execution.backup_record_id)
        if execution.backup_record_id is not None
        else None
    )
    if record is None:
        return _run_failed(
            PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND,
            "원복 근거 없음: 결속된 백업 레코드를 찾을 수 없습니다",
        )
    if record.backup_type != executor.BACKUP_SG_AND_TG_MAPPING:
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            f"백업 레코드 종류 불일치: {record.backup_type}",
        )
    restored = executor.sg_tg_mapping_backup(record.payload)
    if restored is None:
        # 계약을 벗어난 payload로 복원하면 원본과 다른 SG·등록이 선다 — 시작하지 않는다
        logger.critical(
            "sg_tg_backup_payload_invalid",
            extra={
                "execution_id": execution_id,
                "backup_record_id": record.backup_record_id,
            },
        )
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            "원복 근거 없음: 백업 payload가 SG/TG 매핑 계약을 벗어났습니다",
        )

    origin = executions_repo.get_execution(db, execution.parent_execution_id)
    if origin is None:
        raise ValueError(f"원본 실행이 없습니다: {execution.parent_execution_id}")
    evidence_ids = _rollback_evidence_ids(db, origin)
    if not evidence_ids:
        return _run_failed(
            PrecheckReasonCode.PRECHECK_PARAM_INVALID,
            "원복 명령에 실을 근거 ID가 없습니다",
        )

    # REVERT_SIZE와 같은 명령 모양이다 — 원복 값 없이 레코드를 가리키는 id만 싣는다
    payload = _revert_command_payload(
        execution, record, evidence_ids, target.resource_id
    )
    guardrail = _run_rollback_guardrails(db, execution, payload)
    if guardrail.command is None:
        return _rollback_guardrail_outcome(
            execution_id,
            origin.execution_id,
            guardrail,
            event="unisolate_guardrail_rejected",
        )

    outcome = executor.execute_ec2_unisolate(
        execution.target_arn,
        backup=restored,
        record_step=_step_recorder(db, execution_id),
    )
    if outcome.deferred:
        return ExecutionRunOutcome(
            succeeded=False,
            reason_code=outcome.reason_code,
            error_summary=outcome.error_summary,
            deferred=True,
        )
    if not outcome.succeeded:
        return _run_failed(outcome.reason_code, outcome.error_summary, outcome.steps)
    # 보조 ASG 보호 복원 — SG/TG 복원이 끝난 **뒤에** best-effort로만 한다. 캡처한 이전 값으로만
    # 되돌리고(불확실하면 쓰지 않음), 실패는 별도 잔여 레코드가 되며 위 해제 SUCCESS를 막지 않는다.
    # 원본 PROTECT 결과를 AWS 호출 전에 읽고 읽기 트랜잭션을 닫는다. 복원은 그 결과가 "쓰기가
    # 시작됐을 수 있다"는 근거일 때만 쓰고, 쓰기 직전 의도를 먼저 commit한다.
    target_arn = execution.target_arn
    origin_id = origin.execution_id

    def restore_protection() -> ScaleInProtectionResult | None:
        # 조회·commit도 보조 경계 안이다 — 실패하면 보호를 쓰지 않고 해제 SUCCESS는 그대로다
        parent_result = _parse_protection_result(
            executions_repo.get_scale_in_protection_result(db, origin_id)
        )
        db.commit()
        return executor.restore_scale_in_protection(
            target_arn,
            restored,
            parent_result=parent_result,
            record_intent=lambda intent: _store_protection_result(
                db, execution_id, intent
            ),
        )

    _best_effort_protection(db, execution_id, restore_protection)
    return ExecutionRunOutcome(succeeded=True, steps=outcome.steps)


def judge_ec2_unisolate(db: Session, execution_id: str) -> ExecutionJudgement:
    """단계를 남긴 채 IN_PROGRESS인 격리 해제 1건의 종료 판정. (§2-1 B3, ADR-0008 §6)

    여기로 오는 것은 **실행 도중 끊긴 해제**뿐이다. 정상 경로는 dispatcher가 실행 반환으로
    확정한다. 자동 재시도를 하지 않는다는 것이 종료 판정을 하지 않는다는 뜻은 아니므로
    (ADR-0008 §6) 판정 주체를 runner와 짝으로 둔다.

    **성공의 경계는 "백업과 같은 집합이 돌아왔다"** 이다(E2E_DEMO_SCENARIOS §T3-7) — 백업의
    모든 ENI에 백업의 SG 집합이 붙어 있고, 백업의 등록(TG·포트)이 다시 서 있어야 한다
    (`draining`은 등록으로 세지 않는다). SG만 돌아오고 재등록 전에 끊긴 해제를 성공이라
    하면 원본까지 ROLLED_BACK으로 닫혀, 서비스에서 빠진 인스턴스를 다시 볼 자리가 사라진다
    (judge_revert_size가 "타입은 돌아왔으나 멈춰 있다"를 가르는 것과 같은 이유).

    **원복의 원복은 없다**(ADR-0008 §6). 미완이면 FAILED로 두고 사람에게 넘기며, 그 확정이
    원본을 ROLLBACK_FAILED로 옮긴다(_settle_rollback_origin). 조회하지 못하면 보류한다.
    """
    execution = executions_repo.get_execution(db, execution_id)
    if execution is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if execution.runbook_id is not RunbookId.RUNBOOK_EC2_UNISOLATE:
        raise ValueError(f"EC2_UNISOLATE 실행이 아닙니다: {execution.runbook_id.value}")
    if execution.status is not ExecutionStatus.IN_PROGRESS:
        raise ValueError(f"진행 중인 실행이 아닙니다: {execution.status.value}")

    record = (
        executions_repo.get_backup_record(db, execution.backup_record_id)
        if execution.backup_record_id is not None
        else None
    )
    if record is None:
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary="해제 판정 불가: 결속된 백업 레코드를 찾을 수 없습니다",
        )
    target = parse_arn(execution.target_arn)
    if target is None or target.resource_type != "instance":
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=f"인스턴스 ARN이 아닙니다: {execution.target_arn}",
        )
    expected = executor.sg_tg_mapping_backup(record.payload)
    if expected is None:
        logger.critical(
            "sg_tg_backup_payload_invalid",
            extra={
                "execution_id": execution_id,
                "backup_record_id": record.backup_record_id,
            },
        )
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary="해제 판정 불가: 백업 payload가 SG/TG 매핑 계약을 벗어났습니다",
        )

    current, code = executor.current_eni_security_groups(
        target.resource_id, target.region
    )
    if code is PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND:
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=f"해제 판정 불가 — 인스턴스 {target.resource_id}를 찾을 수 없습니다",
        )
    if code is not None:
        return ExecutionJudgement(
            defer_code=code,
            defer_reason=f"{code.value}: 해제 대상 ENI 조회 실패로 판정 보류",
        )
    state, code = executor.current_target_registration(
        expected.target_group_arn,
        target.resource_id,
        expected.target_port,
        target.region,
    )
    if code is PrecheckReasonCode.PRECHECK_TARGET_NOT_FOUND:
        return ExecutionJudgement(
            next_status=ExecutionStatus.FAILED,
            error_summary=(
                f"해제 미완 — Target Group을 찾을 수 없어 재등록을 확인할 수 없습니다:"
                f" {expected.target_group_arn}"
            )[:1024],
        )
    if code is not None:
        return ExecutionJudgement(
            defer_code=code,
            defer_reason=f"{code.value}: Target Group 등록 조회 실패로 판정 보류",
        )

    not_restored = [
        eni.network_interface_id
        for eni in expected.network_interfaces
        if set(current.get(eni.network_interface_id) or ())
        != set(eni.security_group_ids)
    ]
    registered = not _target_deregistered(state)
    if not not_restored and registered:
        # SG/TG 판정이 SUCCESS의 전부다. 끊긴 해제가 보호 복원에 닿지 못했다면 잔여만 명시한다
        _interrupted_protection_residual(
            db, execution, expected.scale_in_protection, phase="RESTORE"
        )
        return ExecutionJudgement(next_status=ExecutionStatus.SUCCESS)
    detail = (
        f"해제 미완 — SG 미복원 ENI {len(not_restored)}/{len(expected.network_interfaces)},"
        f" TG 재등록 {'됨' if registered else '안 됨'}(포트 {expected.target_port})."
        " 자동 재시도 없이 수동 개입으로 전환합니다"
    )
    logger.critical(
        "ec2_unisolate_incomplete",
        extra={
            "execution_id": execution_id,
            "not_restored": ",".join(not_restored),
            "registered": registered,
        },
    )
    return ExecutionJudgement(
        next_status=ExecutionStatus.FAILED, error_summary=detail[:1024]
    )


# --- AI 분석 결과 저장·전이 (Issue #285) ------------------------------------------
#
# agent_dispatcher가 그래프를 부르고 계약 검증까지 마친 출력 1건을 여기서 저장한다.
# 그쪽에 두지 않은 것은, 이 계층이 상태 전이·트랜잭션 경계를 소유하고(파일 헤더)
# **가드레일을 부르고 그 판정을 저장하는 자리가 이미 여기이기 때문이다**
# (_run_rollback_guardrails). 배선이 두 곳으로 갈리면 같은 4단계가 두 규약을 갖는다.
# dispatcher.py가 실행 전이를 이 계층에 내리는 것과 같은 경계다.
#
# **순서가 계약이다. 가드레일이 저장보다 먼저다.**
#   1. 관리 자산 조회(읽기) → 읽기 트랜잭션 종료
#   2. 후보마다 가드레일 4단계 1회 — **트랜잭션 밖**
#   3. 한 트랜잭션에 저장 — 후보(최종 상태)·판정·Terminal 기록·Incident 전이 → commit
#
# 2번이 저장보다 앞서는 이유 둘. 어느 쪽도 순서를 바꾸면 성립하지 않는다.
#   - **저장할 수 없는 값을 저장하지 않는다.** ① Schema Check가 거절하는 값에는 NUL처럼
#     PostgreSQL이 담지 못하는 문자가 있다(ai/guardrails.py _reject_nul). 저장을 먼저 하면
#     그 값이 INSERT에서 DataError로 터져 거절이 기록되는 대신 예외가 나고, 그 Incident는
#     ANALYZING·IN_PROGRESS에 남아 회수를 거쳐 같은 출력을 다시 받는다. 출력 단위의
#     같은 제약은 그래프 호출 직후에도 한 번 본다(agent_dispatcher.py 5번 ⓒ).
#   - **AWS 호출 중 트랜잭션을 열어 두지 않는다.** ④ AWS Dry-Run은 실제 AWS 호출이라
#     응답·재시도 시간만큼 커넥션이 트랜잭션에 묶인다. 모델 호출을 트랜잭션 밖으로 뺀
#     것과 같은 이유다(agent_dispatcher.py 4번).
# ③ ARN Match가 쓰는 자산 조회도 그래서 미리 해석해 집합으로 넘긴다 — 경계가
# ManagedAssetLookup Protocol이라 구현을 바꿔 끼우는 것이고, 판정 기준(수집된 자산인가)은
# 그대로다.
#
# FAILED로 닫는 분석의 요약·재평가는 저장하지 않는다. 요약은 로그로만 남긴다(#285).
# SecOps의 선행 실행이 진행 중이거나 성공·원복 완료라면 해당 실행 상태를 유지한다.
# 선행 실행이 실패·거절로 끝나 FAILED가 된 High 건도 분석 결과를 받는다(#447).
# 저장 직전 Incident 행을 잠그고 선행 실행 상태를 읽어 최종 상태를 정한다.
# 모델·AWS 호출 동안에는 이 잠금과 DB 트랜잭션을 열어 두지 않는다.


@dataclass
class AgentAnalysisOutcome:
    """그래프 출력 1건의 저장 결과 — 발행과 스캔 집계를 정하는 호출부가 읽는 값이다."""

    incident_id: str
    next_status: IncidentStatus
    executable: int
    rejected: int
    occurred_at: datetime  # 승인 대기 시작 시각 또는 Incident.updated_at


def _candidate_command_payload(candidate: RunbookCandidateData) -> dict:
    """저장 전 후보 → 가드레일 ① Schema Check가 받는 경계 JSON.

    display_parameters는 싣지 않는다 — 서버가 parameters에서 파생하는 화면 표시본이라
    검증 대상이 아니고, SchemaCheckedCommand가 추가 필드를 거절한다.
    """
    return {
        "runbook_id": candidate.runbook_id.value,
        "target_arn": candidate.target_arn,
        "parameters": candidate.parameters.model_dump(mode="json"),
        "evidence_ids": list(candidate.evidence_ids),
    }


def _precheck_param_invalid(detail: str) -> PrecheckOutcome:
    """④에 넘길 실행 파라미터를 조립하지 못했다 — AWS를 부르지 않은 거절이다."""
    logger.warning("candidate_precheck_params_failed", extra={"detail": detail[:256]})
    return PrecheckOutcome(
        passed=False,
        reason_code=PrecheckReasonCode.PRECHECK_PARAM_INVALID,
        verification_summary=build_verification_summary(
            VerificationMethod.DESCRIBE,
            verified=["없음(실행 파라미터 조립 실패)"],
            unverified=["AWS 대상 상태", "IAM 권한"],
        ),
    )


def _candidate_precheck(
    command, backup_loader: executor.BackupRecordLoader | None = None
) -> PrecheckOutcome:
    """④ AWS Dry-Run 경계 — 후보 파라미터를 실행 파라미터로 옮겨 executor에 넘긴다.

    조회로 채우는 값은 여기서 AWS에 물어 온다. **Detection 스냅샷의 값을 쓰지 않는다** —
    ④는 "지금 이 조치가 나가는가"를 보는 단계이고 스냅샷은 Incident 생성 근거라 보장의
    종류가 다르다(agent_dispatcher.py 불변식 ⓑ · schemas/intake.py 계약 원칙).

    지금 배선하는 조회는 RIGHTSIZING의 current_instance_type(AWS 조회)과 EC2_ISOLATE의
    target_group_arn·isolation_group_id(자산 DB — resolve_isolation_parameters를 가드레일
    전에 뽑아 backup_loader에 실어 온다) 둘이다. 나머지 FinOps
    후보(ENABLE_AUTOSCALING·EBS_DELETE_UNATTACHED·SG_DELETE_ISOLATED)는 실행 파라미터가
    후보 값과 대상 자원 ID만으로 선다. SecOps NACL_ADD_DENY도 같은 변환을 사용한다.
    보호 자산의 서버 격리 제안도 같은 변환을 사용한다.
    조회 실패는 배선 오류가 아니라 AWS 판정이라 예외가 아니라
    FAIL로 돌려준다(ADR-0007 §1 — 예외로 막는 것은 배선 오류뿐이다).

    **backup_loader는 NACL_RESTORE 후보가 읽는다**(ai/guardrails.CandidatePrecheck가 요구하는
    배선). 백업이 필요한 4종 중 이것만 AI 추천 7종이라 ④까지 온다 — 넘기지 않으면
    precheck가 거절이 아니라 RuntimeError를 낸다. 호출부는 트랜잭션 밖이라 DB 로더가 아니라
    미리 뽑아 둔 조회를 넘긴다(_PrefetchedBackupLoader).
    """
    target = parse_arn(command.target_arn)
    if target is None:
        # ③ ARN Match가 수집된 자산만 통과시키므로 방어적 경로다
        return _precheck_param_invalid(f"target_arn 해석 실패: {command.target_arn}")

    lookups: dict = {}
    if command.runbook_id is RunbookId.RUNBOOK_EC2_RIGHTSIZING:
        current, code = executor.current_instance_type(
            target.resource_id, target.region
        )
        if code is not None:
            return PrecheckOutcome(
                passed=False,
                reason_code=code,
                verification_summary=build_verification_summary(
                    VerificationMethod.DESCRIBE,
                    operations=["describe_instances"],
                    verified=["없음(현재 인스턴스 타입 조회 실패)"],
                    unverified=["AWS 대상 상태", "IAM 권한"],
                ),
            )
        lookups["current_instance_type"] = current
    elif command.runbook_id is RunbookId.RUNBOOK_EC2_ISOLATE:
        # 격리 SG·TG는 AI가 정하지 않는다 — 실행 폴백(_execution_params)과 같은
        # resolve_isolation_parameters의 결과를 가드레일 전에 뽑아 둔 것을 읽는다
        source = getattr(backup_loader, "isolation_parameters", None)
        if source is None:
            # 배선 오류다 — 판정으로 삼키면 "격리 SG 없음" 같은 거절로 둔갑한다(ADR-0007 §1)
            raise RuntimeError(
                "EC2_ISOLATE 후보인데 미리 조회한 격리 파라미터가 배선되지 않았습니다"
            )
        isolation = source(command.target_arn)
        if not isolation.resolved:
            logger.warning(
                "candidate_isolation_parameters_unresolved",
                extra={"detail": (isolation.detail or "")[:256]},
            )
            return PrecheckOutcome(
                passed=False,
                reason_code=isolation.reason_code,
                verification_summary=build_verification_summary(
                    VerificationMethod.DESCRIBE,
                    verified=[
                        "없음(자산 DB에서 격리 SG·Target Group을 하나로 정하지 못함)"
                    ],
                    unverified=["AWS 대상 상태", "IAM 권한"],
                ),
            )
        lookups.update(isolation.as_lookups())

    try:
        parameters = build_precheck_parameters(
            command.runbook_id,
            command.parameters,
            resource_id=target.resource_id,
            evidence_ids=command.evidence_ids,
            **lookups,
        )
    except (ValidationError, ValueError) as exc:
        return _precheck_param_invalid(f"{type(exc).__name__}: {exc}")

    return executor.precheck(
        command.runbook_id, command.target_arn, parameters, backup_loader=backup_loader
    )


def _draft_candidates(
    incident_id: str, output: AgentGraphOutput
) -> list[RunbookCandidateData]:
    """그래프 출력의 후보 초안에 서버 식별자와 초기 상태를 붙인다. 저장은 아직 하지 않는다."""
    return [
        RunbookCandidateData(
            candidate_id=str(uuid.uuid4()),
            incident_id=incident_id,
            runbook_id=draft.runbook_id,
            target_arn=draft.target_arn,
            parameters=draft.parameters,
            evidence_ids=list(draft.evidence_ids),
            status=CandidateStatus.PENDING_VALIDATION,
        )
        for draft in output.candidates
    ]


def _managed_arns(
    db: Session, candidates: list[RunbookCandidateData], owner: TenantAccess | None
) -> set[str]:
    """③ ARN Match가 볼 대상 중 수집된 자산이고 소유 테넌트 계정의 것(in_owner_account). 가드레일 전에 미리 해석한다."""
    return {
        arn
        for arn in {candidate.target_arn for candidate in candidates}
        if assets_repo.get_asset_by_arn(db, arn) is not None and in_owner_account(owner, arn)
    }


def _prefetch_candidate_backups(
    db: Session, candidates: list[RunbookCandidateData]
) -> _PrefetchedBackupLoader:
    """④가 읽을 백업을 가드레일 전에 조회한다 — _managed_arns와 같은 이유(④는 트랜잭션 밖).

    조회 키는 executor가 부를 그대로다 — 런북 명세의 backup_match_params를 후보 값에서
    뽑는다. 후보 → 실행 파라미터 변환이 그 값을 바꾸지 않으므로(build_precheck_parameters)
    ④가 부르는 키와 같다. 키가 갈리면 로더가 예외로 알린다.

    EC2_ISOLATE 후보의 격리 SG·TG도 여기서 뽑는다(_PrefetchedBackupLoader.isolation_parameters).
    """
    records: dict[tuple, executor.BackupRecordView | None] = {}
    for candidate in candidates:
        spec = executor.RUNBOOK_SPECS.get(candidate.runbook_id.value)
        if spec is None or spec.backup_type is None or not spec.backup_match_params:
            continue
        values = candidate.parameters.model_dump()
        match = {key: values.get(key) for key in spec.backup_match_params}
        key = _backup_lookup_key(candidate.target_arn, spec.backup_type, match)
        if key in records:
            continue
        record = _latest_backup_record(
            db, candidate.target_arn, spec.backup_type, match
        )
        records[key] = None if record is None else _backup_view(record)
    # EC2_ISOLATE의 시스템 공급 값 — 실행 폴백과 같은 함수로 뽑는다(resolve_isolation_parameters)
    isolation = {
        candidate.target_arn: resolve_isolation_parameters(db, candidate.target_arn)
        for candidate in candidates
        if candidate.runbook_id is RunbookId.RUNBOOK_EC2_ISOLATE
    }
    return _PrefetchedBackupLoader(records, isolation)


def _guard_candidate(
    candidate: RunbookCandidateData,
    managed: set[str],
    backup_loader: executor.BackupRecordLoader | None = None,
) -> guardrails.GuardrailOutcome:
    """후보 1건에 가드레일 4단계를 1회 수행한다. **DB를 만지지 않는다.**"""
    with log_context(incident_id=candidate.incident_id, candidate_id=candidate.candidate_id):
        return guardrails.run_guardrail_validation(
            GuardrailValidationRequest(
                validation_context=GuardrailValidationContext.AI_CANDIDATE,
                candidate_id=candidate.candidate_id,
                command_payload=_candidate_command_payload(candidate),
            ),
            is_managed_arn=lambda arn: arn in managed,
            precheck=lambda command: _candidate_precheck(
                command, backup_loader=backup_loader
            ),
        )


def _store_candidate(
    db: Session,
    candidate: RunbookCandidateData,
    outcome: guardrails.GuardrailOutcome,
    *,
    tenant_id: str | None,
) -> bool:
    """가드레일을 마친 후보 1건과 그 판정을 저장한다. PASS면 True.

    판정 결과를 저장한다 — 거절이 로그로만 남으면 관제 화면에서 "왜 이 제안이 사라졌는가"를
    답할 자리가 없다(_run_rollback_guardrails와 같은 이유). 실행 시점에는 다시 부르지
    않는다(파일 헤더 · Issue #113 §2).

    후보를 PENDING_VALIDATION으로 넣었다가 옮기지 않고 **최종 상태로 한 번에 넣는다** —
    같은 트랜잭션 안에서 두 번 쓰는 것이고, 중간 상태를 볼 수 있는 조회자가 없다.
    """
    passed = outcome.result.result is GuardrailDecision.PASS
    payload = _candidate_command_payload(candidate)
    stored = candidate.model_copy(
        update={
            "status": (
                CandidateStatus.EXECUTABLE if passed else CandidateStatus.REJECTED
            )
        }
    )
    incidents_repo.add_candidate(db, stored)
    guardrails_repo.add_evaluation(
        db,
        validation_context=GuardrailValidationContext.AI_CANDIDATE,
        result=outcome.result,
        candidate_id=candidate.candidate_id,
        validated_command=payload if outcome.command is not None else None,
    )
    if not passed:
        _record_guardrail_block(db, candidate.incident_id, tenant_id, outcome.result)
    return passed


def _log_dropped_summary(incident_id: str, output: AgentGraphOutput) -> None:
    """저장하지 않는 요약을 로그로 남긴다 — 후보가 0개인 이유를 볼 자리가 여기뿐이다.

    줄마다 자른다. 모델이 길이를 스스로 정하는 문자열이라 상한이 없으면 로그 한 줄이
    무한정 길어진다(ai/guardrails.py의 위반 항목 절단과 같은 이유).
    """
    if not output.summary_lines:
        return
    logger.info(
        "agent_summary_dropped",
        extra={
            "incident_id": incident_id,
            "invocation_status": output.invocation_status.value,
            "summary_lines": [line[:256] for line in output.summary_lines],
        },
    )


def record_agent_analysis(
    db: Session,
    incident_id: str,
    output: AgentGraphOutput,
    *,
    savings_estimator: Callable[[RunbookCandidateData], AISavingsEstimate]
    | None = None,
) -> AgentAnalysisOutcome:
    """그래프 출력 1건 → 가드레일 1회 + 후보 저장 + ANALYZING 이탈. 순서는 파일 절 참조.

    FinOps의 무제안·전체 거절은 기존 FAILED 정책을 유지한다. SecOps는 정상 분석 후
    제안이 없어도 AWAITING_CLOSURE에서 사용자 판단을 기다리고 분석·거절 근거를 보존한다.
    실행 중이면 ACTION_IN_PROGRESS가 우선이다. 분석 실패는 요약·재평가를 비운다.
    보호 자산의 격리 후보는 모델 출력과 별도로 서버가 공급하며 같은 가드레일을 거친다.
    모델 출력 후보가 통과한 경우에만 AGENT_WAIT의 대기 시각을 기록하며 자동 격리 엔진은 기동하지 않는다.
    """
    candidates = _draft_candidates(incident_id, output)
    incident_context = incidents_repo.get_incident(db, incident_id)
    if incident_context is None:
        raise ValueError(f"Incident를 찾을 수 없습니다: {incident_id}")
    isolation_offer = _protected_isolation_offer(db, incident_context)
    if isolation_offer is not None:
        candidates.append(isolation_offer)
    # 가드레일 ③ · ④ 는 인시던트의 소유 테넌트로 본다(#533 E) — 소유를 모르면 AWS 를 부르지 않는다
    owner = tenant_access_for(db, incident_context.tenant_id)
    managed = _managed_arns(db, candidates, owner) if candidates else set()
    backups = _prefetch_candidate_backups(db, candidates)
    estimate_finops = (
        savings_estimator is not None
        and incident_context.category is IncidentCategory.FINOPS
    )
    # 가드레일 ④가 AWS를 부르는 동안 트랜잭션을 열어 두지 않는다
    db.rollback()

    with tenant_scope(owner):
        guarded = [
            (candidate, _guard_candidate(candidate, managed, backups))
            for candidate in candidates
        ]

    # 모든 후보의 가드레일 뒤, 잠금·저장 전이다. 모델 대기 중 DB transaction을 열지 않는다.
    if estimate_finops:
        guarded = [
            (
                candidate.model_copy(
                    update={"ai_savings_estimate": savings_estimator(candidate)}
                ),
                outcome,
            )
            if (
                outcome.result.result is GuardrailDecision.PASS
                and candidate.runbook_id is RunbookId.RUNBOOK_EC2_RIGHTSIZING
            )
            else (candidate, outcome)
            for candidate, outcome in guarded
        ]

    incident = incidents_repo.lock_incident(db, incident_id)
    if incident is None:
        raise ValueError(f"Incident를 찾을 수 없습니다: {incident_id}")
    previous_status = incident.status
    is_secops = incident.category is IncidentCategory.SECOPS
    permitted = {IncidentStatus.ANALYZING}
    if is_secops:
        permitted.update(
            {IncidentStatus.ACTION_IN_PROGRESS, IncidentStatus.AWAITING_CLOSURE}
        )
        # High 선차단이 실패·거절로 끝나면 분석 전에 FAILED가 된다. 그 건만 받는다 —
        # 분석 스캔도 같은 조건으로 집는다(incidents_repo.list_pending_agent_analysis).
        # 받지 않으면 호출 상태가 Terminal로 가지 못해 종료 게이트가 영원히 닫힌다. (Issue #447)
        if previous_status is IncidentStatus.FAILED and any(
            item.trigger_source is TriggerSource.PRE_MITIGATION_0_5S
            for item in executions_repo.list_by_incident(db, incident_id)
        ):
            permitted.add(IncidentStatus.FAILED)
    if previous_status not in permitted:
        raise ValueError(
            f"분석 결과를 저장할 수 없는 Incident 상태: {previous_status.value}"
        )

    executable = 0
    model_executable = 0
    for candidate, outcome in guarded:
        if _store_candidate(db, candidate, outcome, tenant_id=incident.tenant_id):
            executable += 1
            if isolation_offer is None or candidate.candidate_id != isolation_offer.candidate_id:
                model_executable += 1
    rejected = len(guarded) - executable

    target = IncidentStatus.AWAITING_APPROVAL if executable else IncidentStatus.FAILED
    if is_secops:
        executions = executions_repo.list_by_incident(db, incident_id)
        if any(item.status in EXECUTION_NON_TERMINAL_STATUSES for item in executions):
            target = IncidentStatus.ACTION_IN_PROGRESS
        elif not executable and (
            (
                not executions
                and output.invocation_status is not AgentInvocationStatus.FAILED
            )
            or any(item.status in EXECUTION_SETTLED_STATUSES for item in executions)
        ):
            target = IncidentStatus.AWAITING_CLOSURE
    keep_summary = output.invocation_status is not AgentInvocationStatus.FAILED and (
        is_secops or target is not IncidentStatus.FAILED
    )
    if not keep_summary:
        _log_dropped_summary(incident_id, output)
    if not incidents_repo.finish_agent_invocation(
        db,
        incident_id,
        output.invocation_status,
        summary_lines=(list(output.summary_lines) if keep_summary else None),
        reviewed_risk_level=(
            output.reviewed_risk_level if is_secops and keep_summary else None
        ),
        failure_reason=output.failure_reason,
        no_action_reason=output.no_action_reason,
    ):
        raise ValueError(f"AI 호출 종료 전이 실패: {incident_id}")
    if not incidents_repo.update_incident_status(
        db, incident_id, expected=previous_status, next_status=target
    ):
        # ANALYZING은 관제자 종료 처리의 출발 상태가 아니라(INCIDENT_RESOLVABLE_STATUSES)
        # 분석 중에 상태가 옮겨 갈 경로가 없다. commit 없이 던져 세션 정리에서 되돌린다
        raise ValueError(f"Incident 상태 전이 실패: {incident_id}")

    wait_started = None
    if (
        is_secops
        and model_executable
        and target is IncidentStatus.AWAITING_APPROVAL
        and incident.response_mode is ResponseMode.AGENT_WAIT
        and incident.agent_wait_started_at is None
    ):
        wait_started = datetime.now(UTC)
        incidents_repo.set_agent_wait(
            db,
            AgentWaitSchedule(
                incident_id=incident_id,
                started_at=wait_started,
                response_deadline_at=wait_started + timedelta(seconds=60),
            ),
        )

    # 플랫폼 활동 로그(#589) — 실패는 호출 상태 FAILED 뿐이다(무제안 · 전체 거절도 분석은 끝났다). 사유 없는
    # FAILED 생산자도 계약상 있어(schemas/agents.py) 그때는 호출 상태 값을 사유로 싣는다
    analysis_failed = output.invocation_status is AgentInvocationStatus.FAILED
    analysis_details = {"before": previous_status.value, "after": target.value}
    if analysis_failed:
        analysis_details["reason_code"] = (
            output.failure_reason or output.invocation_status
        ).value
    platform_events_repo.record_platform_event(
        db,
        PlatformEventAction.INCIDENT_ANALYZE,
        platform_events_repo.SYSTEM,
        outcome=(
            PlatformEventOutcome.FAILED if analysis_failed else PlatformEventOutcome.SUCCEEDED
        ),
        tenant_id=incident.tenant_id,
        target_id=incident.incident_id,
        details=analysis_details,
    )

    # 분석이 어떻게 끝났는지를 도메인과 무관하게 남긴다(#424) — SecOps 조회 응답의
    # analysis_result와 같은 판정이다. FinOps는 무제안·전체 거절도 Incident FAILED로 닫혀
    # 응답만으로는 갈리지 않으므로 이 줄이 그 구분을 남기는 자리다.
    # 조회 실패도 저장과 함께 되돌릴 수 있게 commit 전에 계산한다. autoflush=False인
    # 세션에서도 방금 저장한 후보·평가를 읽도록 먼저 flush한다.
    db.flush()
    analysis = analysis_result_from(
        output.invocation_status,
        guardrails_repo.candidate_evaluations_by_incident(db, [incident_id]).get(
            incident_id, []
        ),
        failure_reason=output.failure_reason,
        no_action_reason=output.no_action_reason,
    )
    db.commit()
    incident = incidents_repo.get_incident(db, incident_id)
    # Core UPDATE는 세션이 든 객체를 갱신하지 않는다 — 발행에 실을 시각을 되읽는다
    db.refresh(incident)
    logger.info(
        "agent_analysis_recorded",
        extra={
            "incident_id": incident_id,
            "invocation_status": output.invocation_status.value,
            "incident_status": target.value,
            "executable": executable,
            "rejected": rejected,
            "analysis_result": analysis.status.value,
            "guardrail_rejections": [
                item.model_dump(mode="json") for item in analysis.guardrail_rejections
            ],
            "failure_reason": (
                analysis.failure_reason.value if analysis.failure_reason is not None else None
            ),
            "no_action_reason": (
                analysis.no_action_reason.value if analysis.no_action_reason is not None else None
            ),
        },
    )
    return AgentAnalysisOutcome(
        incident_id=incident_id,
        next_status=target,
        executable=executable,
        rejected=rejected,
        occurred_at=wait_started or incident.updated_at,
    )


# --- 차단 뒤 해제 제안 (Issue #329) ------------------------------------------------
#
# NACL_RESTORE는 롤백 3종이 아니라 AI 추천 7종이라, [해제] 버튼은 복구 목록
# (available_recovery_runbook_ids — 계약상 롤백 3종만)이 아니라 EXECUTABLE 후보
# (recommendations)에서 렌더된다. 그런데 후보가 생기는 문(record_agent_analysis)은
# ANALYZING에서만 열리고, 차단이 SUCCESS로 닫히면 인시던트는 AWAITING_CLOSURE로 간다 —
# 해제 후보를 만들 주체가 없었다. 여기가 그 주체다.
#
# **값은 AI가 아니라 차단의 백업 레코드에서만 온다.** 슬롯(rule_number·egress)과 대상은
# 차단이 자기 행에 결속한 백업에서, 근거(evidence_ids)는 차단 후보에서 가져온다 — 되돌리는
# 값을 백업에서만 읽는 ADR-0004 정책 ③과 같은 방향이다. 모델을 다시 부르지 않으므로 원클릭
# 해제가 모델 출력에 흔들리지 않는다.
#
# **가드레일 4단계는 AI 후보와 똑같이 1회 지난다** — 사전 조회 → 트랜잭션 밖 가드레일 →
# 저장, record_agent_analysis와 같은 순서다. 검증 문맥은 AI_CANDIDATE다. 저장된 행이 AI
# 후보와 같은 문(_executable_candidate)으로 접수되므로, 문맥을 가르면 같은 접수 경로 뒤에
# 두 종류의 판정 기록이 섞인다(문맥을 새로 둘지는 #329 결정 1 — 계약 소유자 판단).
#
# 부르는 쪽은 dispatcher의 주기 스캔이다(executions_repo.list_release_offer_pending).
# 차단 확정 직후에 곧바로 부르지 않고 스캔으로 두는 이유는 **확정과 제안 사이에서
# 프로세스가 죽어도 다음 주기가 이어받게** 하기 위해서다 — 제안이 유실되면 우리가 넣은
# 차단을 화면에서 풀 방법이 사라진다. 멱등의 관문은 "이 인시던트에 NACL_RESTORE 후보가
# 이미 있는가"(상태 불문) 하나다. 거절된 제안도 다시 만들지 않는다 — ADR-0004 정책 ④의
# 무재시도와 같은 이유이며, 그때 인시던트는 AWAITING_CLOSURE에 머문다.
#
# 인시던트당 해제 제안은 하나다. 활성 후보가 (incident, runbook)당 1개라는 부분 유니크
# 인덱스(db/models.py uq_runbook_candidates_active)가 이미 그렇게 묶고 있다.

# 해제 제안을 받는 인시던트 상태. **AWAITING_CLOSURE만이 아니다** — 차단이 닫힐 때 다른
# 제안이 남아 있으면 AWAITING_APPROVAL이고, 다른 실행이 진행 중이면 ACTION_IN_PROGRESS다.
# 셋 모두 EXECUTABLE 후보가 있어도 상세 응답 계약(api/incidents.py)을 깨지 않는다
# (AWAITING_CLOSURE는 이 자리에서 AWAITING_APPROVAL로 옮긴다). RESOLVED는 관제자가 해제
# 없이 닫기로 판단한 것이고, FAILED·ANALYZING은 성공한 차단 뒤에 오는 자리가 아니다.
RELEASE_OFFERABLE_STATUSES: frozenset[IncidentStatus] = frozenset(
    {
        IncidentStatus.AWAITING_CLOSURE,
        IncidentStatus.AWAITING_APPROVAL,
        IncidentStatus.ACTION_IN_PROGRESS,
    }
)
PROTECTED_ISOLATION_OFFERABLE_STATUSES = RELEASE_OFFERABLE_STATUSES | {IncidentStatus.FAILED}


@dataclass(frozen=True)
class CandidateOffer:
    """서버 승인 제안 1건의 결과 — 발행과 스캔 집계를 정하는 호출부가 읽는 값이다.

    candidate_status가 None이면 저장하지 않은 것이고 skipped_reason이 이유다.
    """

    incident_id: str
    candidate_status: CandidateStatus | None = None  # EXECUTABLE | REJECTED
    skipped_reason: str | None = None
    incident_status: IncidentStatus | None = None
    incident_updated_at: datetime | None = None  # WS 봉투의 occurred_at


def _release_skipped(incident_id: str, execution_id: str, reason: str) -> CandidateOffer:
    # 근거가 없는 차단은 후보 행이 생기지 않아 매 주기(DISPATCH_INTERVAL_SECONDS) 다시
    # 걸린다 — 신호는 주기 요약의 release_skipped 카운터가 나르므로 행 단위 로그는 debug다
    # (dispatcher.py dispatch_runner_missing과 같은 규약)
    logger.debug(
        "release_offer_skipped",
        extra={
            "incident_id": incident_id,
            "execution_id": execution_id,
            "reason": reason,
        },
    )
    return CandidateOffer(incident_id=incident_id, skipped_reason=reason)


def _release_candidate(
    db: Session, block: models.ActionExecution
) -> tuple[RunbookCandidateData | None, str | None]:
    """차단 실행 1건 → 해제 후보 초안. 만들 수 없으면 (None, 사유).

    백업은 **차단 자기 행에 결속된 것**만 쓴다. 대상 기준 조회(_latest_backup_record)로
    찾지 않는 이유는 이 제안이 "그 차단"을 푸는 것이기 때문이다 — 조회는 가드레일 ④와
    해제 실행이 따로 한 번씩 하고, 셋이 같은 레코드를 가리키는지는 ④의 지문 대조가 본다.
    남의 실행이 만든 레코드는 받지 않는다(_recovery_backup_record_id와 같은 이유).
    """
    record = (
        executions_repo.get_backup_record(db, block.backup_record_id)
        if block.backup_record_id is not None
        else None
    )
    if record is None or record.execution_id != block.execution_id:
        return None, "차단 실행에 결속된 백업 레코드가 없습니다"
    if record.backup_type != executor.BACKUP_NACL_RULE_INDEX:
        return None, "차단 실행의 백업 종류가 NACL 규칙 index가 아닙니다"
    if record.target_arn != block.target_arn:
        return None, "백업 레코드가 차단 대상과 다른 자원을 가리킵니다"
    backup = executor.nacl_rule_backup(record.payload)
    if backup is None:
        return None, "백업 payload에 규칙 슬롯이 없습니다"

    source = (
        incidents_repo.get_candidate(db, block.candidate_id)
        if block.candidate_id is not None
        else None
    )
    evidence_ids = source.evidence_ids if source is not None else []
    if source is None and block.trigger_source is TriggerSource.PRE_MITIGATION_0_5S:
        try:
            command = guardrails.AutoNaclDenyCommand.model_validate(block.validated_command)
        except ValidationError:
            return None, "자동 차단의 저장된 실행 명령을 읽을 수 없습니다"
        if command.target_arn != block.target_arn:
            return None, "자동 차단 명령의 대상이 실행 대상과 다릅니다"
        evidence_ids = command.evidence_ids
    if not evidence_ids:
        return None, "차단 후보의 근거(evidence_ids)가 없습니다"

    try:
        return (
            RunbookCandidateData(
                candidate_id=str(uuid.uuid4()),
                incident_id=block.incident_id,
                runbook_id=RunbookId.RUNBOOK_NACL_RESTORE,
                target_arn=record.target_arn,
                parameters={"rule_number": backup.rule_number, "egress": backup.egress},
                evidence_ids=list(evidence_ids),
                status=CandidateStatus.PENDING_VALIDATION,
            ),
            None,
        )
    except ValidationError as exc:
        return None, f"해제 후보 계약 위반: {exc.error_count()}건"


def _candidate_already_offered(db: Session, incident_id: str, runbook_id: RunbookId) -> bool:
    return any(
        row.runbook_id is runbook_id
        for row in incidents_repo.list_candidates(db, incident_id)
    )


def _store_candidate_offer(
    db: Session,
    candidate: RunbookCandidateData,
    outcome: guardrails.GuardrailOutcome,
    *,
    offerable_statuses: frozenset[IncidentStatus],
    execution_id: str | None = None,
) -> CandidateOffer:
    """가드레일을 마친 서버 후보를 저장하고, 통과했으면 인시던트를 승인 대기로 올린다.

    **후보 저장과 상태 전이는 한 트랜잭션이다.** AWAITING_CLOSURE에 EXECUTABLE 후보가 붙은
    채 커밋되면 상세 응답 계약이 거절해 조회가 500이 된다(api/incidents.py).

    가드레일이 AWS를 부르는 동안 관제자가 인시던트를 닫았을 수 있어 잠근 뒤 다시 본다.
    그때는 저장하지 않는다 — 판정 기록도 남기지 않는 것은, 받을 인시던트가 없는 제안의
    판정은 "왜 이 제안이 사라졌는가"에 답할 대상이 없기 때문이다.
    """
    incident_id = candidate.incident_id
    incident = incidents_repo.lock_incident(db, incident_id)
    if incident is None:
        raise ValueError(f"서버 제안의 인시던트가 없습니다: {incident_id}")
    if incident.status not in offerable_statuses:
        db.commit()  # 쓴 것 없이 잠금만 놓는다
        return CandidateOffer(
            incident_id=incident_id,
            skipped_reason=f"인시던트가 {incident.status.value}로 옮겨 갔습니다",
        )
    if _candidate_already_offered(db, incident_id, candidate.runbook_id):
        db.commit()
        return CandidateOffer(incident_id=incident_id, skipped_reason="후보가 이미 있습니다")
    if candidate.runbook_id is RunbookId.RUNBOOK_EC2_ISOLATE and (
        not _protected_isolation_recorded(db, incident_id)
        or any(
            row.runbook_id is RunbookId.RUNBOOK_EC2_ISOLATE
            for row in executions_repo.list_by_incident(db, incident_id)
        )
    ):
        db.commit()
        return CandidateOffer(incident_id=incident_id, skipped_reason="보호 생략의 후속 제안 대상이 아닙니다")

    passed = _store_candidate(db, candidate, outcome, tenant_id=incident.tenant_id)
    if passed and incident.status in {IncidentStatus.AWAITING_CLOSURE, IncidentStatus.FAILED}:
        if not incidents_repo.update_incident_status(
            db,
            incident_id,
            expected=incident.status,
            next_status=IncidentStatus.AWAITING_APPROVAL,
        ):
            # 잠그고 들어왔으므로 실패할 이유가 없다. 통과시키면 AWAITING_CLOSURE에 제안이
            # 붙는다 — commit 없이 던져 세션 정리에서 되돌린다
            raise ValueError(f"Incident 상태 전이 실패: {incident_id}")
    elif passed:
        # 상태는 그대로여도 상세 응답의 제안 목록이 바뀌었으므로 updated_at은 올린다
        incidents_repo.touch_incident(db, incident_id)

    db.commit()
    db.refresh(incident)
    status = CandidateStatus.EXECUTABLE if passed else CandidateStatus.REJECTED
    logger.info(
        (
            "release_offer_recorded" if candidate.runbook_id is RunbookId.RUNBOOK_NACL_RESTORE
            else "protected_isolation_offer_recorded"
        ),
        extra={
            "incident_id": incident_id,
            "execution_id": execution_id,
            "candidate_id": candidate.candidate_id,
            "candidate_status": status.value,
            "incident_status": incident.status.value,
        },
    )
    return CandidateOffer(
        incident_id=incident_id,
        candidate_status=status,
        incident_status=incident.status,
        incident_updated_at=incident.updated_at,
    )


def offer_nacl_release(db: Session, execution_id: str) -> CandidateOffer:
    """SUCCESS로 끝난 차단 1건에 해제 후보를 만든다 — 초안 → 가드레일 1회 → 저장. (Issue #329)

    순서는 record_agent_analysis와 같다. ③이 볼 관리 자산과 ④가 읽을 백업을 미리 조회하고,
    **가드레일 ④가 AWS를 부르는 동안 트랜잭션을 열어 두지 않는다.**
    """
    block = executions_repo.get_execution(db, execution_id)
    if block is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if block.runbook_id is not RunbookId.RUNBOOK_NACL_ADD_DENY:
        # 배선 오류다 — 해제 제안을 낳는 조치는 차단 하나뿐이다
        raise ValueError(f"NACL_ADD_DENY 실행이 아닙니다: {block.runbook_id.value}")
    incident_id = block.incident_id
    if block.status is not ExecutionStatus.SUCCESS:
        db.commit()
        return _release_skipped(
            incident_id, execution_id, f"차단이 {block.status.value}로 끝났습니다"
        )

    candidate, problem = _release_candidate(db, block)
    if candidate is None:
        db.commit()
        return _release_skipped(incident_id, execution_id, problem or "")

    # 가드레일 ③ · ④ 는 차단 실행 행의 소유 테넌트로 본다(#533 E)
    owner = tenant_access_for(db, block.tenant_id)
    managed = _managed_arns(db, [candidate], owner)
    backups = _prefetch_candidate_backups(db, [candidate])
    # 읽기만 했다 — rollback이 아니라 commit으로 닫는 것은 dispatcher 규약이다(호출부가 같은
    # 세션에 얹어 둔 작업을 잃지 않게)
    db.commit()

    with tenant_scope(owner):
        outcome = _guard_candidate(candidate, managed, backups)
    return _store_candidate_offer(
        db, candidate, outcome, offerable_statuses=RELEASE_OFFERABLE_STATUSES,
        execution_id=execution_id,
    )


def offer_protected_isolation(db: Session, incident_id: str) -> CandidateOffer:
    """보호 생략 뒤 아직 없는 승인 후보를 공급한다. 분석 이후 태그 변경·프로세스 재시작도 같은 경로다."""
    incident = incidents_repo.get_incident(db, incident_id)
    if (
        incident is None
        or incident.status not in PROTECTED_ISOLATION_OFFERABLE_STATUSES
        or not _protected_isolation_recorded(db, incident_id)
    ):
        db.rollback()
        return CandidateOffer(incident_id=incident_id, skipped_reason="보호 생략의 후속 제안 대상이 아닙니다")
    candidate = _protected_isolation_offer(db, incident)
    if candidate is None:
        db.rollback()
        return CandidateOffer(incident_id=incident_id, skipped_reason="격리 후보를 공급할 수 없는 상태이거나 근거가 없습니다")
    owner = tenant_access_for(db, incident.tenant_id)
    managed = _managed_arns(db, [candidate], owner)
    backups = _prefetch_candidate_backups(db, [candidate])
    db.rollback()
    with tenant_scope(owner):
        outcome = _guard_candidate(candidate, managed, backups)
    return _store_candidate_offer(
        db, candidate, outcome, offerable_statuses=PROTECTED_ISOLATION_OFFERABLE_STATUSES,
    )


# ==============================================================================
# §차단 24시간 고정 만료 — 시스템 발동 해제 (Post-MVP T-11 · #597)
# ==============================================================================
# 차단(NACL_ADD_DENY)이 SUCCESS로 끝난 뒤 NACL_DENY_TTL이 지나면 dispatcher가 해제(NACL_RESTORE)를
# **시스템 발동**으로 예약한다. 관제자 복구 접수(_recoverable_origin)와 같은 꼴이되 근거는 승인
# 후보가 아니라 **원본 차단 실행**이다 — 후보 없이 실행된 차단도 같은 만료를 받는다. 사람 승인
# 접수(reserve_execution)는 SYSTEM 행위자를 거절하고 USER_APPROVAL을 고정하므로 그 함수를 넓히지
# 않고 옆에 둔다. 해제 후보(offer_nacl_release)는 다시 만들지 않는다.
#
# 파라미터는 원본에 결속된 백업 레코드에서 채우고, 그 레코드를 **예약 시점에** 해제 실행에
# 결속한다 — 실행(run_nacl_restore_execution → load_nacl_restore_backup)은 결속된 레코드를 그대로
# 쓰고, 삭제 직전 현물과 fingerprint를 대조한다(executor.execute_nacl_restore). 그 대조가 이
# 경로의 가드레일 ④다. 원본 하나에 만료 해제는 한 번이다(deduplication_key). 규칙이 손으로
# 지워져 실행이 실패해도 재시도하지 않는다 — 만료 스캔(executions_repo.list_nacl_deny_expired)이
# 상태 불문 "해제 실행 있음"으로 그 차단을 뺀다.
#
# 인시던트 상태와 무관하게 고정이다 — 운영자가 "차단 유지하고 종료"한 인시던트의 차단도
# 만료된다(NACL 인바운드 규칙 할당량 20개). 인시던트는 복구 접수와 같이 ACTION_IN_PROGRESS로
# 옮기고 RESOLVED에서 오면 종료 판단을 지운다(_move_incident_to_in_progress). 해제가 끝나면
# 시스템이 닫지 않고 운영자가 다시 닫는다.

# 고정 24시간 단순판(SSOT §확정 결정 로그 2026-11-06). 고객별 설정 · 연장 · 예고는 범위 밖이라
# 설정이 아니라 상수다.
NACL_DENY_TTL = timedelta(hours=24)


@dataclass(frozen=True)
class ExpiryReservation:
    """만료 해제 접수 1건의 결과 — 발행과 스캔 집계를 정하는 호출부가 읽는 값이다.

    execution_id가 None이면 예약하지 않은 것이고 skipped_reason이 이유다.
    """

    incident_id: str
    execution_id: str | None = None  # 접수한 NACL_RESTORE 실행
    skipped_reason: str | None = None
    incident_updated_at: datetime | None = None  # WS 봉투의 occurred_at


def nacl_deny_expiry_deduplication_key(block_execution_id: str) -> str:
    """원본 차단 1건에 만료 해제 접수는 하나다."""
    return f"nacl-deny-expiry:{block_execution_id}"


def _expiry_skipped(incident_id: str, execution_id: str, reason: str) -> ExpiryReservation:
    # 예약하지 않은 차단은 다음 주기에 다시 걸린다 — 신호는 주기 요약의 expiry_skipped 카운터가
    # 나르므로 행 단위 로그는 debug다(_release_skipped와 같은 규약)
    logger.debug(
        "nacl_deny_expiry_skipped",
        extra={"incident_id": incident_id, "execution_id": execution_id, "reason": reason},
    )
    return ExpiryReservation(incident_id=incident_id, skipped_reason=reason)


def _expiry_backup(
    db: Session, block: models.ActionExecution
) -> tuple[models.BackupRecord | None, NaclRuleIndexBackup | None, str | None]:
    """원본 차단에 결속된 백업 레코드와 규칙 좌표. 쓸 수 없으면 (None, None, 사유).

    _release_candidate와 같은 기준이다 — 차단 자기 행에 결속된 레코드만 쓰고, 대상 기준
    조회로 "아마 이 규칙"을 찾지 않는다. 백업이 없으면 해제를 시작하지 않는다(ADR-0008 §1 ④).
    """
    record = (
        executions_repo.get_backup_record(db, block.backup_record_id)
        if block.backup_record_id is not None
        else None
    )
    if record is None or record.execution_id != block.execution_id:
        return None, None, "차단 실행에 결속된 백업 레코드가 없습니다"
    if record.backup_type != executor.BACKUP_NACL_RULE_INDEX:
        return None, None, "차단 실행의 백업 종류가 NACL 규칙 index가 아닙니다"
    if record.target_arn != block.target_arn:
        return None, None, "백업 레코드가 차단 대상과 다른 자원을 가리킵니다"
    backup = executor.nacl_rule_backup(record.payload)
    if backup is None:
        return None, None, "백업 payload에 규칙 슬롯이 없습니다"
    return record, backup, None


def reserve_nacl_deny_expiry(
    db: Session, execution_id: str, *, now: datetime | None = None
) -> ExpiryReservation:
    """만료된 차단 1건에 해제 실행을 시스템 발동으로 접수한다 — 잠금 → 만료 재확인 → 백업 →
    정지 · 동시 실행 확인 → 예약 → 감사 기록 → 상태 전이 → commit. (T-11 · #597)

    스캔 목록은 식별자뿐이라 잠근 뒤 만료 조건을 다시 본다 — 목록을 읽은 뒤 관제자가 해제를
    접수했을 수 있다. **동시에** 들어오는 관제자 접수와는 인시던트 잠금으로 직렬화한다(아래 주석).
    그 밖의 경로가 같은 규칙을 먼저 지웠더라도 해제 실행은 삭제 직전 현물 대조(fingerprint)에서
    "규칙 없음"으로 끝난다 — 같은 규칙을 두 번 지우거나 남의 규칙을 지우는 일은 없다.

    정지 테넌트의 차단은 예약하지 않는다. 실행 행을 남기면 dispatcher가 시작 관문에서 FAILED로
    닫고(refuse_start_if_tenant_suspended) 만료 스캔은 그 차단을 다시 집지 않아 규칙이 영구히
    남는다. 다음 주기에 다시 본다.
    """
    now = now or datetime.now(UTC)
    block = executions_repo.lock_execution(db, execution_id)
    if block is None:
        raise ValueError(f"실행 레코드를 찾을 수 없습니다: {execution_id}")
    if block.runbook_id is not RunbookId.RUNBOOK_NACL_ADD_DENY:
        # 배선 오류다 — 만료로 해제되는 조치는 차단 하나뿐이다
        raise ValueError(f"NACL_ADD_DENY 실행이 아닙니다: {block.runbook_id.value}")
    incident_id = block.incident_id

    if (
        block.status is not ExecutionStatus.SUCCESS
        or block.finished_at is None
        or block.finished_at + NACL_DENY_TTL > now
    ):
        db.commit()
        return _expiry_skipped(incident_id, execution_id, "만료된 SUCCESS 차단이 아닙니다")
    record, backup, problem = _expiry_backup(db, block)
    if record is None or backup is None:
        db.commit()
        return _expiry_skipped(incident_id, execution_id, problem or "")
    # 관제자 해제 접수(reserve_execution → _executable_candidate)는 인시던트를 먼저 잠근 채 실행 행을
    # 넣고 commit한다. 같은 잠금을 여기서 먼저 잡아야 그 접수와 직렬화된다 — 저쪽이 먼저면 아래
    # 동시 실행 확인이 그 해제를 보고, 이쪽이 먼저면 저쪽이 무효화된 후보를 보고 409로 끝난다.
    # 잠금 순서는 실행(차단) → 인시던트로 close_execution과 같다
    if incidents_repo.lock_incident(db, incident_id) is None:
        raise ValueError(f"차단이 가리키는 인시던트가 없습니다: {incident_id}")
    if _tenant_suspended(db, block.tenant_id):
        db.commit()
        return _expiry_skipped(incident_id, execution_id, "테넌트가 정지 상태입니다")
    # 같은 대상 확인은 대상 잠금 안에서 한다(T-10 · #595). 다른 인시던트의 접수는 위 인시던트 잠금으로
    # 줄을 서지 않으므로, 잠금 없이 보면 그 접수의 미커밋 행을 못 본 채 둘 다 통과한다. 잠금 순서는
    # 실행(차단) → 인시던트 → 대상이다
    if _active_on_target(db, block.target_arn):
        # 같은 NACL에 끝나지 않은 실행(관제자 해제 · 다른 차단)이 있다 — 그 실행이 끝난 뒤의
        # 주기가 다시 본다. 관제자 해제였으면 만료 스캔이 더는 집지 않는다
        db.commit()
        return _expiry_skipped(incident_id, execution_id, "같은 대상에 진행 중인 실행이 있습니다")

    key = nacl_deny_expiry_deduplication_key(block.execution_id)
    if executions_repo.get_by_deduplication_key(db, key) is not None:
        db.commit()
        return _expiry_skipped(incident_id, execution_id, "만료 해제가 이미 접수됐습니다")

    target = parse_arn(record.target_arn)
    if target is None:
        db.commit()
        return _expiry_skipped(incident_id, execution_id, "차단 대상 ARN을 읽을 수 없습니다")
    # 실행 파라미터는 후보의 검증된 명령이 아니라 백업 레코드에서 채운다. evidence_id 자리는 원본
    # 차단 실행이다 — 이 접수의 근거가 그 실행이고, 후보 없이 실행된 차단에도 같은 값이 있다
    parameters = NaclRestoreParameters(
        network_acl_id=target.resource_id,
        rule_number=backup.rule_number,
        egress=backup.egress,
        evidence_id=block.execution_id,
    )
    command = {
        "runbook_id": RunbookId.RUNBOOK_NACL_RESTORE.value,
        "target_arn": record.target_arn,
        "parameters": parameters.model_dump(mode="json"),
        "evidence_ids": [block.execution_id],
    }
    try:
        # SAVEPOINT로 감싸는 이유는 reserve_execution과 같다 — 제약 위반 뒤에도 재조회를 이어 간다
        with db.begin_nested():
            execution = executions_repo.create_execution(
                db,
                incident_id=incident_id,
                runbook_id=RunbookId.RUNBOOK_NACL_RESTORE,
                target_arn=record.target_arn,
                trigger_source=TriggerSource.NACL_DENY_EXPIRED_24H,
                deduplication_key=key,
                backup_record_id=record.backup_record_id,
                validated_command=command,
            )
    except IntegrityError:
        raced = executions_repo.get_by_deduplication_key(db, key)
        if raced is None:
            raise  # 중복 방지 키가 아닌 다른 제약 위반이다
        db.commit()
        return _expiry_skipped(incident_id, execution_id, "만료 해제가 이미 접수됐습니다")
    audit_repo.record_execution_started(db, execution, audit_repo.SYSTEM)
    # 아직 서 있는 [해제] 후보는 무효화한다 — 지울 규칙이 이 실행으로 사라지므로 해제가 끝난 뒤
    # 인시던트가 승인 대기로 되돌아가 빈 버튼을 보이지 않게. 다른 런북의 제안은 건드리지 않는다
    for candidate in incidents_repo.list_candidates(
        db, incident_id, status=CandidateStatus.EXECUTABLE
    ):
        if candidate.runbook_id is RunbookId.RUNBOOK_NACL_RESTORE:
            incidents_repo.update_candidate_status(
                db,
                candidate.candidate_id,
                expected=CandidateStatus.EXECUTABLE,
                next_status=CandidateStatus.INVALIDATED,
            )
    _move_incident_to_in_progress(db, incident_id)
    # 새로 예약한 해제만 남긴다 — 위의 건너뜀 · 경합 패배는 다음 주기에 다시 보는 판정일 뿐이다(#589)
    platform_events_repo.record_platform_event(
        db,
        PlatformEventAction.ACTION_AUTO_TRIGGER,
        platform_events_repo.SYSTEM,
        tenant_id=execution.tenant_id,
        target_id=execution.execution_id,
    )
    reserved_id = execution.execution_id
    finished_at = block.finished_at
    db.commit()

    incident = incidents_repo.get_incident(db, incident_id)
    logger.info(
        "nacl_deny_expiry_reserved",
        extra={
            "incident_id": incident_id,
            "block_execution_id": execution_id,
            "execution_id": reserved_id,
            "finished_at": finished_at.isoformat(),
        },
    )
    return ExpiryReservation(
        incident_id=incident_id,
        execution_id=reserved_id,
        incident_updated_at=incident.updated_at if incident is not None else None,
    )


def recommendation_evidence(
    candidate: models.RunbookCandidate,
    incident_evidence: Sequence[models.Evidence],
) -> GuardDutyRecommendationEvidence | None:
    """후보가 가리키는 근거가 정확히 하나이고 그것이 같은 인시던트의 GuardDuty THREAT 사본이면 그 투영. (#598)

    incident_evidence는 호출부가 이미 범위를 확인한 인시던트의 근거만이다. 그 안에 없는 ID(다른 인시던트의
    근거)는 따라가지 않는다. 저장된 사본만 읽고 판정은 하지 않는다 — 판정은 후보의 저장본이다.
    """
    if len(candidate.evidence_ids) != 1:
        return None
    [evidence_id] = candidate.evidence_ids
    row = next(
        (
            item for item in incident_evidence
            if item.evidence_id == evidence_id and item.incident_id == candidate.incident_id
        ),
        None,
    )
    if row is None or row.evidence_type is not EvidenceType.THREAT:
        return None
    try:
        evidence = mappers.to_evidence_item(row)
    except ValidationError:
        # 원문 · ValidationError는 탐지 내용을 담을 수 있어 남기지 않는다
        logger.warning(
            "recommendation_evidence_unavailable",
            extra={"incident_id": candidate.incident_id, "evidence_id": evidence_id},
        )
        return None
    return isolation_recommendation.guardduty_recommendation_evidence(evidence)


def nacl_release_expires_at(
    db: Session,
    candidate: models.RunbookCandidate,
    executions: Sequence[models.ActionExecution],
) -> datetime | None:
    """[해제] 후보에 표시할 24시간 만료 시각 — 읽기 시점에 원본 차단 행에서만 계산한다. (#597)

    후보는 원본 차단을 가리키는 열이 없다. 그래서 같은 인시던트의 차단 중 **같은 대상**이고
    **결속된 백업의 슬롯(rule_number · egress)이 후보와 같으며** 후보보다 먼저 접수된 것을 고르되
    (_expiry_backup — 만료 스캔과 같은 백업 기준), 먼저 만료 스캔과 같은 자격(SUCCESS이고 그 차단을
    되돌린 해제 실행이 없다 — list_nacl_deny_expired의 _no_restore_execution_for_block)으로 거른다.
    TTL 경과는 보지 않는다 — 아직 오지 않은 만료도 보여야 한다. 거른 뒤 정확히 하나일 때만 그
    finished_at + TTL이고, 없거나 여럿이면(이력이 모호하다) None이다. finished_at이 없어도 None이다.
    상태는 파생하지 않고 지난 시각도 그대로 둔다. 해제 후보가 아닌 추천도 None이다.
    """
    if candidate.runbook_id is not RunbookId.RUNBOOK_NACL_RESTORE:
        return None
    slot = (candidate.parameters.get("rule_number"), candidate.parameters.get("egress"))
    matching: list[models.ActionExecution] = []
    for block in executions:
        if (
            block.runbook_id is not RunbookId.RUNBOOK_NACL_ADD_DENY
            or block.target_arn != candidate.target_arn
            or block.created_at > candidate.created_at
        ):
            continue
        _, backup, _ = _expiry_backup(db, block)
        if backup is not None and (backup.rule_number, backup.egress) == slot:
            matching.append(block)
    if not matching:
        return None
    eligible_ids = set(
        db.execute(
            select(models.ActionExecution.execution_id).where(
                models.ActionExecution.execution_id.in_([b.execution_id for b in matching]),
                models.ActionExecution.status == ExecutionStatus.SUCCESS,
                executions_repo._no_restore_execution_for_block(),
            )
        ).scalars()
    )
    eligible = [b for b in matching if b.execution_id in eligible_ids]
    if len(eligible) != 1 or eligible[0].finished_at is None:
        return None
    return eligible[0].finished_at + NACL_DENY_TTL
