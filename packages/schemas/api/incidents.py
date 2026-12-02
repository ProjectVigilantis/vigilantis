# ==============================================================================
# [파일 설명]  담당: 안성일 (AI/Guardrail · Architect)
# GET /api/v1/incidents/{id}(상세)·GET /api/v1/incidents(목록) 외부 응답 DTO입니다.
# Dashboard(FE)와의 공개 계약입니다. (확정 설계 4.3 + PROJECT_STATUS API 계약)
#
# 계약 원칙
#   - title은 SECOPS 필수·FINOPS nullable — 카드 제목이 곧 위협 이름이라 SECOPS는
#     비면 제목이 자원 ID가 된다(Issue #200). 위협 이름은 만드는 시점에 이미 정해져
#     있어 AI를 기다리지 않는다. FINOPS는 진단명이라 분석 전 null이며, 그 경우 FE가
#     category+대상 ARN 축약으로 표시한다(Issue #45 코멘트).
#   - 목록(IncidentListItem)은 상세의 부분집합이다. 정렬 created_at 내림차순·
#     전체 반환(페이지네이션 Post-MVP)·필터 검증은 라우터 계약이다.
#   - 초기 판정과 AI 사후 평가 분리: initial_risk_level(불변)과 reviewed_risk_level을
#     서로 덮어쓰지 않는다. 평가 전·실패 시 reviewed는 null.
#   - FINOPS는 두 위험도·response_mode가 전부 null이다(위험 대응 축 없음).
#   - threat_context는 저장된 위협 관측에서 파생한다. SSH 출발지 IP와 OPEN_IP의
#     노출 CIDR을 구분하고 대상은 subject_arn을 쓴다. AI 분석 상태와 무관하며,
#     FINOPS·조회 가능한 위협 문맥이 없는 SECOPS는 null이다(위협 없음 의미 아님).
#   - summary_lines는 분석 완료 시 정확히 3개, 분석 중·분석 실패 시 빈 배열.
#   - analysis_result는 SECOPS의 저장된 분석 결과다. 무제안·전체 거절·실패를 구분하며
#     현재 제안 목록·실행 결과·사용자 종료 판단과 독립이다. FINOPS는 null이다.
#     분석 호출이 FAILED로 닫혔으면 failure_reason에 사유 코드를 싣는다. 서버가 접수 사실로
#     확정한 '제공할 자동 조치 없음'의 이유는 failure_reason과 별개인 no_action_reason에 싣고,
#     진단을 마치면 NO_PROPOSAL, 진단이 실패하면 FAILED와 함께 온다. (Issue #693)
#     status NO_ACTION_AVAILABLE은 SecOps 진단 도입 전에 닫힌 기록(빈 조치 메뉴·IPv6 SSH
#     출발지)에만 있다. 그 인시던트 status는 분석 실패와 같은 규칙으로 정해졌고(선행 실행이
#     없으면 FAILED) 관제자 종료 처리로 닫는다. (Issue #434)
#   - recommendations는 AI 추천 가능(본편 7종)·Guardrail PASS 제안만 담고,
#     Incident당 같은 runbook_id는 최대 1개 — (incident_id, runbook_id)가 외부 식별자.
#     display_parameters는 화면 표시 전용이라 실행 요청에 되돌려 받지 않는다.
#     recommendation_basis는 후보 생성 시점의 서버 판정 저장본, recommendation_evidence는 후보가 가리키는
#     같은 인시던트의 GuardDuty 근거 사본 투영이다. 둘 다 실행 권한 · 자동 대응과 무관하다. (Issue #598)
#   - executions의 available_recovery_runbook_ids는 롤백 3종만 — 관제자 복구 조치.
#     (RUNBOOK_NACL_RESTORE는 AI 추천 가능한 주 조치라 recommendations 경로)
#     이 필드는 PR #44에서 팀 계약으로 확정됐다.
#   - resolution·resolved_at은 관제자가 종료 처리하며 남긴 판단이다. status가
#     RESOLVED인 것과 동시에 채워지고, 그 전에는 둘 다 null이다 — 상태만 옮기고
#     판단을 빠뜨리면 왜 종료됐는지 남지 않는다. 관제자 복구 접수로 재개되면
#     (ADR-0004) 다시 null이 된다 — "지금 이 인시던트가 종료된 이유"를 말하는
#     값이라 재개된 뒤에는 거짓이 되기 때문이다. 목록에는 넣지 않는다. (Issue #199)
#     NO_FURTHER_ACTION은 서비스 추가 조치 없는 종료이며 위협 해소·최적화 완료가 아니다.
#     선택적 resolution_note는 종료 판단과 함께 저장하고 복구 재개 시 함께 비운다.
#   - executions의 verification_hold는 판정 불가 보류 기록이다 — AWS에 물어보지 못해
#     실행 결과를 확정하지 못했을 때의 사유 코드·횟수·시각. status가 UNVERIFIED면
#     반드시 있고, 판정이 내려진 SUCCESS·ROLLBACK_INITIATED에는 오지 않는다. (Issue #249)
#   - auto_isolation_block(상세만)은 서버가 사람 없이 걸 자동 발동(High 선차단·Medium 1분
#     격리)이 지금 막혀 있으면 그 이유, 아니면 null이다. 읽을 때 서버의 실제 접수 관문과 같은
#     판정으로 계산한다 — 화면이 「실행 예정」 안내를 끌지 정하는 근거다. 자동 발동 대상이 아닌
#     건(Low·분석 뒤 High·이미 발동한 건)도 null이고, FINOPS는 늘 null이다.
#     서버 후보만 있어 Medium 자동 응답 기한이 시작되지 않은 건은 WAIT_NOT_STARTED로 안내한다.
#     테넌트 설정이 바뀌어도 이벤트가 나가지 않으므로 다시 읽을 때까지 낡을 수 있다. (Issue #521)
# ==============================================================================

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum, unique
from ipaddress import ip_address, ip_network
from typing import Annotated, Literal, Optional

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

from ..guardduty import GuardDutyActivity
from ..recommendations import IsolationRecommendationBasis
from ..runbooks import AI_RECOMMENDABLE_RUNBOOK_IDS, ROLLBACK_RUNBOOK_IDS, RunbookId
from ..savings import AISavingsEstimate, validate_candidate_savings
from .actions import ExecutionStatus
from .analysis import AnalysisResult, AnalysisResultStatus
from .assets import UtcDateTime


@unique
class IncidentCategory(str, Enum):
    FINOPS = "FINOPS"
    SECOPS = "SECOPS"


@unique
class IncidentStatus(str, Enum):
    ANALYZING = "ANALYZING"                  # AI 분석 또는 Guardrail 검증 미완
    AWAITING_APPROVAL = "AWAITING_APPROVAL"  # 실행 가능한 제안 ≥1, 진행 중 실행 없음
    ACTION_IN_PROGRESS = "ACTION_IN_PROGRESS"
    # 실행 완료 뒤 또는 정상 SecOps 분석의 무제안·전체 거절 뒤 사용자 판단 대기.
    # 남은 제안·진행 중 실행은 없다. 시스템이 먼저 RESOLVED로 옮기면 사용자
    # 종료 API가 멱등 경로로 떨어져 판단을 남길 수 없으므로 자동 종료하지 않는다.
    AWAITING_CLOSURE = "AWAITING_CLOSURE"
    RESOLVED = "RESOLVED"                    # 더 진행할 제안·실행 없음(자산 원복 의미 아님)
    FAILED = "FAILED"                        # 흐름 진행 불가(수행된 조치 결과는 executions)


@unique
class RiskLevel(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@unique
class ResponseMode(str, Enum):
    """SSOT 3단계 위험 대응 — 실제 적용된 현재 대응 경로."""

    PRE_MITIGATION_0_5S = "PRE_MITIGATION_0_5S"
    AGENT_WAIT = "AGENT_WAIT"
    TIMEOUT_ISOLATION_1M = "TIMEOUT_ISOLATION_1M"


@unique
class AutoIsolationBlock(str, Enum):
    """자동 발동(High 선차단·Medium 1분 격리)이 막힌 이유. 정지가 아니면 사람의 승인이 필요하다. (Issue #521)

    값은 서버 접수 관문의 건너뜀 사유와 같은 철자다. 둘 다 해당하면 TENANT_SUSPENDED 다 —
    정지는 자동 조치 설정과 무관한 원격 회수라 다시 켜도 풀리지 않는다(ADR-0012 §3).
    """

    #: 테넌트가 정지(SUSPENDED)됐다 — 플랫폼이 그 계정에 새로 들어가지 않는다(T-4 · #533).
    TENANT_SUSPENDED = "TENANT_SUSPENDED"
    #: 테넌트가 자동 조치를 껐다. 또는 그 발동을 정한 시각(High 접수 시각·Medium 응답 기한)이
    #: 마지막으로 다시 켠 시각 이전이다 — 꺼진 동안의 판단은 다시 켜도 사람 없이 실행하지 않는다.
    AUTO_ACTION_DISABLED = "AUTO_ACTION_DISABLED"
    #: 위협 유형 자체가 자동 발동 대상이 아니다. 관제자 승인 제안과 자동 발동을 구분한다.
    THREAT_TYPE_NOT_ELIGIBLE = "THREAT_TYPE_NOT_ELIGIBLE"
    #: 보호 태그에 해당하거나, 보호 판정으로 이미 관제자에게 넘겨 타임아웃 감시에서 제외됐다.
    PROTECTED_TAG = "PROTECTED_TAG"
    #: 승인 후보는 있지만 자동 격리 응답 기한이 시작되지 않았다.
    WAIT_NOT_STARTED = "WAIT_NOT_STARTED"


@unique
class ResolutionJudgement(str, Enum):
    """사용자 종료 판단. 추가 조치 없이 종료해도 위협 해소·차단 해제를 뜻하지 않는다.

    JUSTIFIED는 수행한 대응에 대한 판단이다. NO_FURTHER_ACTION은 SecOps·FinOps 제안
    거절·무제안·가드레일 전체 거절·분석 실패 뒤 추가 조치를 하지 않는 공통 판단이다.
    기존 FE와의 호환성을 위해 실행 이력 없는 JUSTIFIED 종료도 계속 허용한다.
    저장된 JUSTIFIED만으로 실제 조치 수행 여부를 판단하지 않는다.
    `과잉이었다`는 기존 해제 실행 경로이며 종료 값으로 추가하지 않는다.
    """

    JUSTIFIED = "JUSTIFIED"    # 수행된 대응이 정당했다
    NO_FURTHER_ACTION = "NO_FURTHER_ACTION"


def _storable_resolution_note(value: str) -> str:
    if "\x00" in value:
        raise ValueError("종료 사유에 NUL 문자를 사용할 수 없습니다")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("종료 사유는 유효한 UTF-8 문자열이어야 합니다") from exc
    return value


ResolutionNote = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=1000),
    AfterValidator(_storable_resolution_note),
]


class ResolveIncidentRequest(BaseModel):
    """POST /api/v1/incidents/{incident_id}/resolve 요청 본문.

    Idempotency Key를 받지 않는다 — 종료는 AWS를 바꾸지 않고 Incident 상태 하나만
    옮기므로 조건부 갱신 자체가 멱등이다. 이미 종료된 건의 재요청은 처음 저장된
    판단을 그대로 돌려준다(schemas/api/actions.py의 실행 접수와 다른 점).
    """

    model_config = ConfigDict(extra="forbid")

    resolution: ResolutionJudgement
    resolution_note: ResolutionNote | None = None


class SshBruteForceThreatContext(BaseModel):
    """SSH 시도에서 관측한 출발지 IP. 대상은 Incident의 subject_arn이다."""

    model_config = ConfigDict(extra="forbid")

    event_type: Literal["SSH_BRUTE_FORCE"]
    source_ip: str = Field(min_length=1, description="관측된 출발지 IPv4 또는 IPv6 주소")

    @field_validator("source_ip")
    @classmethod
    def _valid_ip(cls, value: str) -> str:
        ip_address(value)
        return value


class OpenIpThreatContext(BaseModel):
    """보안 그룹 인그레스가 허용한 네트워크 범위. 관측된 공격자 IP가 아니다."""

    model_config = ConfigDict(extra="forbid")

    event_type: Literal["OPEN_IP"]
    exposed_cidr: str = Field(min_length=1, description="노출된 IPv4 또는 IPv6 CIDR")

    @field_validator("exposed_cidr")
    @classmethod
    def _valid_cidr(cls, value: str) -> str:
        if "/" not in value:
            raise ValueError("exposed_cidr에는 네트워크 prefix가 필요합니다")
        ip_network(value)
        return value


# events는 이 모듈의 위험도·대응 타입을 사용한다. 공개 discriminator는 문자열
# Literal로 두어 내부 이벤트 계약을 역으로 import하지 않는다 (Issue #362).
ThreatContext = Annotated[
    SshBruteForceThreatContext | OpenIpThreatContext,
    Field(discriminator="event_type"),
]


class GuardDutyRecommendationEvidence(BaseModel):
    """추천 후보가 가리키는 불변 THREAT 근거(GuardDuty 탐지 사본)의 투영 (#598).

    같은 인시던트의 근거 사본에서만 만들며 원문 payload나 일반 근거 조회가 아니다. 관측 사실이고 판정이 아니다.
    """

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(min_length=1)
    target_arn: str = Field(min_length=1)
    finding_id: str = Field(min_length=1)
    finding_type: str = Field(min_length=1)
    resource_type: str = Field(min_length=1)
    first_seen_at: UtcDateTime
    last_seen_at: UtcDateTime
    activity: GuardDutyActivity | None = Field(
        default=None,
        description="null은 활동 사실을 읽기 전에 저장된 탐지(수집 안 됨)다. 칸별 ABSENT·UNRECOGNIZED·INVALID와 다르다.",
    )


class RecommendationItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    runbook_id: RunbookId
    target_arn: str = Field(min_length=1)
    display_parameters: dict[str, str] = Field(default_factory=dict)
    ai_savings_estimate: AISavingsEstimate | None = Field(
        default=None,
        description=(
            "RIGHTSIZING 조치의 AI 참고 추정. USD/월 730시간의 Linux 공유 온디맨드 "
            "컴퓨팅 비용만 비교하며 실제 청구액이 아니다. ESTIMATED만 금액·근거가 있고 "
            "UNAVAILABLE/INVALID는 amount=null이다. 기존 후보·비대상 조치는 필드가 null이다. "
            "단가는 AI 추정, 금액·설명은 서버가 작성하며 "
            "basis.explanation_source는 필수 SERVER_TEMPLATE이다."
        ),
    )
    expires_at: UtcDateTime | None = Field(
        default=None,
        description=(
            "차단 해제(RUNBOOK_NACL_RESTORE) 제안의 자동 만료 예정 시각. 조회 시점에 원본 "
            "차단(RUNBOOK_NACL_ADD_DENY)의 finished_at + 24시간으로 계산하며 저장하지 않는다. "
            "원본이 없거나 SUCCESS가 아니거나 finished_at이 없으면, 그리고 해제 제안이 "
            "아닌 추천이면 null이다. 이미 지난 시각도 그대로 내려간다."
        ),
    )
    evidence_ids: list[str] = Field(
        default_factory=list, description="후보가 저장한 근거 ID 목록. 다른 인시던트의 근거를 따라가지 않는다.",
    )
    recommendation_basis: IsolationRecommendationBasis | None = Field(
        default=None,
        description=(
            "서버 규칙이 후보 생성 시점에 한 번 남긴 격리 추천 판정. 조회 때 다시 계산하지 않는다. "
            "CONDITIONALLY_RECOMMENDED도 승인 시 정당한 업무·승인된 테스트 여부 확인이 필요하다. "
            "null은 판정 기록이 없는 후보(이전 후보 포함)이며 실행 권한과 무관하다."
        ),
    )
    recommendation_evidence: GuardDutyRecommendationEvidence | None = Field(
        default=None,
        description=(
            "후보가 가리키는 근거가 이 인시던트의 GuardDuty 탐지 사본 하나일 때 그 투영. "
            "그 밖에는 null이다. 값이 있어도 판정을 뜻하지 않는다."
        ),
    )

    @model_validator(mode="after")
    def _basis_and_evidence_match_refs(self):
        # 판정·근거 투영은 후보가 가리키는 사본 하나에 묶인다 — 다른 사본의 판정처럼 보이지 않게
        if self.recommendation_basis is not None and (
            self.runbook_id is not RunbookId.RUNBOOK_EC2_ISOLATE or len(self.evidence_ids) != 1
        ):
            raise ValueError(
                "recommendation_basis는 RUNBOOK_EC2_ISOLATE이고 evidence_id가 정확히 하나일 때만 둘 수 있습니다"
            )
        if self.recommendation_evidence is not None and (
            self.evidence_ids != [self.recommendation_evidence.evidence_id]
        ):
            raise ValueError("recommendation_evidence는 evidence_ids의 유일한 근거여야 합니다")
        return self

    @model_validator(mode="after")
    def _ai_recommendable_only(self):
        # ADR-0004 정책 ②: AI 추천은 본편 7종만 — 롤백 3종은 recommendations에 못 온다
        if self.runbook_id.value not in AI_RECOMMENDABLE_RUNBOOK_IDS:
            raise ValueError("recommendations에는 AI 추천 가능 Runbook(본편 7종)만 올 수 있습니다")
        validate_candidate_savings(
            self.ai_savings_estimate, self.runbook_id, self.target_arn,
            self.display_parameters.get("target_instance_type"),
        )
        return self


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


class ExecutionVerificationHold(BaseModel):
    """판정 불가 보류 기록 — AWS에 물어보지 못해 실행 결과를 확정하지 못한 이력. (Issue #249)

    읽는 법은 실행 status가 정한다.
      - IN_PROGRESS: **재시도 중**이다. 서버가 간격을 두고 다시 묻는다.
      - UNVERIFIED: 재시도를 소진해 자동 판정을 멈췄다. 자동 원복은 하지 않았고,
        자산 상태를 관제자가 확인해야 한다(관제자 복구 경로는 열려 있다).
      - FAILED: 실행 전 상태 대조에서 멈춰 자산을 만지지 않았거나, 롤백 자식이 원복
        결과를 확인하지 못한 것이다.
      - ROLLED_BACK·ROLLBACK_FAILED: 확인 불가였던 원본을 관제자 복구가 이어받은 뒤다.
    판정이 내려지면 서버가 지운다 — 그래서 SUCCESS·ROLLBACK_INITIATED에는 오지 않는다.

    reason_code의 어휘는 가드레일 ④와 같은 사유 코드 표(PRECHECK_*)다. 실행·판정이 AWS
    오류를 분류하는 표가 하나이기 때문이다(services/aws/errors.py).
    """

    model_config = ConfigDict(extra="forbid")

    reason_code: str = Field(min_length=1)
    attempts: int = Field(ge=1)
    first_failed_at: UtcDateTime
    last_failed_at: UtcDateTime

    @field_validator("reason_code")
    @classmethod
    def _known_reason_code(cls, value: str) -> str:
        # 어휘의 원천은 schemas.guardrails.PrecheckReasonCode다. 모듈 상단에서 가져오지
        # 않는 것은 guardrails가 이 패키지(api.assets)를 import해 순환 import가 되기
        # 때문이다 — 목록을 여기 다시 적는 대신 검증 시점에 원천을 부른다.
        from ..guardrails import PrecheckReasonCode

        try:
            return PrecheckReasonCode(value).value
        except ValueError:
            raise ValueError(f"알 수 없는 판정 불가 사유 코드입니다: {value}") from None

    @model_validator(mode="after")
    def _failures_in_order(self):
        if _as_utc(self.last_failed_at) < _as_utc(self.first_failed_at):
            raise ValueError("last_failed_at은 first_failed_at보다 앞설 수 없습니다")
        return self


# 판정이 내려져 보류 기록이 지워진 뒤에만 오는 상태 (Issue #249)
_HOLD_CLEARED_STATUSES: frozenset[ExecutionStatus] = frozenset(
    {ExecutionStatus.SUCCESS, ExecutionStatus.ROLLBACK_INITIATED}
)


class ExecutionSummaryItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    execution_id: str = Field(min_length=1)
    runbook_id: RunbookId
    status: ExecutionStatus
    available_recovery_runbook_ids: list[RunbookId] = Field(default_factory=list)
    # 판정 불가 보류 기록 — 없으면 null (Issue #249)
    verification_hold: Optional[ExecutionVerificationHold] = None
    created_at: UtcDateTime = Field(
        description="실행 행 생성(예약) 시각. AWS 조치의 실제 시작 시각이 아니다.",
    )
    finished_at: Optional[UtcDateTime] = Field(
        None, description="기록된 완료 시각. null은 기록 부재이며 결과는 status로 판정한다.",
    )
    parent_execution_id: Optional[str] = Field(
        None, min_length=1,
        description="원복 자식이 참조하는 원 실행 ID. null은 원 실행 부재이며 값이 있어도 원복 성공은 아니다.",
    )
    updated_at: UtcDateTime

    @model_validator(mode="after")
    def _recovery_is_rollback_only(self):
        for rid in self.available_recovery_runbook_ids:
            if rid.value not in ROLLBACK_RUNBOOK_IDS:
                raise ValueError(
                    "available_recovery_runbook_ids에는 롤백 3종만 올 수 있습니다"
                    " (주 조치 계열 복구는 recommendations 경로)"
                )
        return self

    @model_validator(mode="after")
    def _hold_matches_status(self):
        # UNVERIFIED는 "무엇을 확인하지 못했는가"가 관제자 판단의 근거라 기록 없이 오지 않는다
        if self.status is ExecutionStatus.UNVERIFIED and self.verification_hold is None:
            raise ValueError("UNVERIFIED이면 verification_hold가 있어야 합니다")
        # 판정이 내려진 상태에 보류가 붙어 있으면 성공한 실행에 경고가 그려진다
        if self.status in _HOLD_CLEARED_STATUSES and self.verification_hold is not None:
            raise ValueError(f"{self.status.value}이면 verification_hold는 null이어야 합니다")
        return self


class IncidentResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(min_length=1)
    title: Optional[str] = Field(None, min_length=1)
    subject_arn: str = Field(min_length=1)
    category: IncidentCategory
    status: IncidentStatus
    initial_risk_level: Optional[RiskLevel] = None
    reviewed_risk_level: Optional[RiskLevel] = None
    response_mode: Optional[ResponseMode] = None
    threat_context: ThreatContext | None = Field(
        None, description="저장된 위협 문맥. null은 문맥 부재이며 위협 없음 판정이 아니다.",
    )
    summary_lines: list[str] = Field(default_factory=list)
    analysis_result: AnalysisResult | None = None
    evidence_ids: list[str] = Field(default_factory=list)
    recommendations: list[RecommendationItem] = Field(default_factory=list)
    executions: list[ExecutionSummaryItem] = Field(default_factory=list)
    resolution: Optional[ResolutionJudgement] = None
    resolution_note: ResolutionNote | None = None
    resolved_at: Optional[UtcDateTime] = None
    auto_isolation_block: Optional[AutoIsolationBlock] = None
    created_at: UtcDateTime
    updated_at: UtcDateTime

    @model_validator(mode="after")
    def _enforce_contract(self):
        # FINOPS에는 위험 대응 축이 없다 — 자동 발동도 없다
        if self.category == IncidentCategory.FINOPS and (
            self.initial_risk_level is not None
            or self.reviewed_risk_level is not None
            or self.response_mode is not None
            or self.auto_isolation_block is not None
        ):
            raise ValueError(
                "FINOPS는 initial_risk_level·reviewed_risk_level·response_mode·"
                "auto_isolation_block이 null이어야 합니다"
            )

        if self.category == IncidentCategory.FINOPS and self.threat_context is not None:
            raise ValueError("FINOPS는 threat_context가 null이어야 합니다")

        if self.category == IncidentCategory.FINOPS and self.analysis_result is not None:
            raise ValueError("FINOPS는 analysis_result가 null이어야 합니다")

        # SECOPS 카드 제목은 위협 이름이다 — null이면 FE fallback이 자원 ID를 제목으로 쓴다
        if self.category == IncidentCategory.SECOPS and self.title is None:
            raise ValueError("SECOPS는 title이 필수입니다(위협 이름)")

        # 분석 완료 = 정확히 3줄, 그 외 = 빈 배열
        if len(self.summary_lines) not in (0, 3):
            raise ValueError("summary_lines는 빈 배열 또는 정확히 3개여야 합니다")

        # Incident당 같은 runbook_id 제안은 최대 1개
        rec_ids = [r.runbook_id.value for r in self.recommendations]
        if len(rec_ids) != len(set(rec_ids)):
            raise ValueError("recommendations에 같은 runbook_id가 중복될 수 없습니다")

        # 상태 ↔ 목록 정합 (설계 4.3 상태 정의에서 직접 도출되는 것만 강제)
        in_progress = any(
            e.status in (ExecutionStatus.IN_PROGRESS, ExecutionStatus.ROLLBACK_INITIATED)
            for e in self.executions
        )
        if self.status == IncidentStatus.AWAITING_APPROVAL:
            if not self.recommendations:
                raise ValueError("AWAITING_APPROVAL이면 실행 가능한 제안이 1개 이상이어야 합니다")
            if in_progress:
                raise ValueError("AWAITING_APPROVAL이면 진행 중인 실행이 없어야 합니다")
        if self.status == IncidentStatus.ACTION_IN_PROGRESS and not in_progress:
            raise ValueError("ACTION_IN_PROGRESS이면 진행 중인 실행이 1개 이상이어야 합니다")
        if self.status == IncidentStatus.AWAITING_CLOSURE:
            # 무제안·전체 거절 외에 평가 기록이 없는 기존 사건도 조회한다.
            # UNAVAILABLE 허용은 읽기 계약이며 분석 성공이나 종료 가능 여부를 뜻하지 않는다.
            closure_without_execution = (
                self.category == IncidentCategory.SECOPS
                and self.analysis_result is not None
                and self.analysis_result.status in (
                    AnalysisResultStatus.NO_PROPOSAL,
                    AnalysisResultStatus.GUARDRAIL_REJECTED,
                    AnalysisResultStatus.UNAVAILABLE,
                )
            )
            if not self.executions and not closure_without_execution:
                raise ValueError("AWAITING_CLOSURE에는 실행 이력 또는 SecOps 무제안·평가 기록 없음 결과가 필요합니다")
            if in_progress:
                raise ValueError("AWAITING_CLOSURE이면 진행 중인 실행이 없어야 합니다")
        if (
            self.status
            in (
                IncidentStatus.ANALYZING,
                IncidentStatus.AWAITING_CLOSURE,
                IncidentStatus.RESOLVED,
                IncidentStatus.FAILED,
            )
            and self.recommendations
        ):
            raise ValueError(f"{self.status.value}이면 recommendations는 빈 배열이어야 합니다")
        if self.status == IncidentStatus.ANALYZING and self.summary_lines:
            raise ValueError("ANALYZING이면 summary_lines는 빈 배열이어야 합니다")
        if self.status == IncidentStatus.RESOLVED and in_progress:
            raise ValueError("RESOLVED이면 진행 중인 실행이 없어야 합니다")

        # 종료 판단은 RESOLVED와 함께 채워진다. 한쪽만 있으면 화면이 판단 없는
        # 종료나 종료되지 않은 판단을 그리게 된다 (Issue #199)
        if (self.resolution is None) != (self.resolved_at is None):
            raise ValueError("resolution과 resolved_at은 함께 채워지거나 함께 null이어야 합니다")
        if self.status != IncidentStatus.RESOLVED and self.resolution is not None:
            raise ValueError("RESOLVED가 아니면 resolution·resolved_at은 null이어야 합니다")
        if self.resolution_note is not None and self.resolution is None:
            raise ValueError("종료 사유는 종료 판단과 함께 저장합니다")

        return self


class IncidentListItem(BaseModel):
    """목록 항목 — 상세(IncidentResponse)의 부분집합 (Issue #45 코멘트 확정)."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(min_length=1)
    title: Optional[str] = Field(None, min_length=1)
    subject_arn: str = Field(min_length=1)
    category: IncidentCategory
    status: IncidentStatus
    initial_risk_level: Optional[RiskLevel] = None
    reviewed_risk_level: Optional[RiskLevel] = None
    response_mode: Optional[ResponseMode] = None
    analysis_result: AnalysisResult | None = None
    threat_context: ThreatContext | None = Field(
        None, description="저장된 위협 문맥. null은 문맥 부재이며 위협 없음 판정이 아니다.",
    )
    created_at: UtcDateTime
    updated_at: UtcDateTime

    @model_validator(mode="after")
    def _enforce_contract(self):
        # 상세와 같은 불변식: FINOPS에는 위험 대응 축이 없다
        if self.category == IncidentCategory.FINOPS and (
            self.initial_risk_level is not None
            or self.reviewed_risk_level is not None
            or self.response_mode is not None
        ):
            raise ValueError(
                "FINOPS는 initial_risk_level·reviewed_risk_level·response_mode가 null이어야 합니다"
            )

        if self.category == IncidentCategory.FINOPS and self.threat_context is not None:
            raise ValueError("FINOPS는 threat_context가 null이어야 합니다")
        if self.category == IncidentCategory.FINOPS and self.analysis_result is not None:
            raise ValueError("FINOPS는 analysis_result가 null이어야 합니다")

        # 상세와 같은 불변식: SECOPS 카드 제목은 위협 이름이다
        if self.category == IncidentCategory.SECOPS and self.title is None:
            raise ValueError("SECOPS는 title이 필수입니다(위협 이름)")
        return self


class IncidentsResponse(BaseModel):
    """GET /api/v1/incidents 목록 봉투 — 페이지네이션 필드는 Post-MVP에 추가한다."""

    model_config = ConfigDict(extra="forbid")

    items: list[IncidentListItem] = Field(default_factory=list)
