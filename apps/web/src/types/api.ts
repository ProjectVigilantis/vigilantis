// API 계약 타입 — packages/schemas/api/(PR #44·#47)를 그대로 미러링한 FE의 유일한 계약 타입 정의 위치입니다.

/** UTC ISO 8601 문자열(예: "2026-08-14T10:05:00Z"). */
export type IsoDateTime = string;

/* ────────────────────────────── errors.py ────────────────────────────── */

/** REST 공통 오류 코드. 괄호는 계약상 HTTP 상태. */
export type ErrorCode =
  | 'INCIDENT_NOT_FOUND' // 404 — 요청의 테넌트 범위 밖도 404(존재를 알리지 않는다)
  | 'IDEMPOTENCY_KEY_CONFLICT' // 409
  | 'PROPOSAL_NOT_EXECUTABLE' // 409
  | 'TARGET_EXECUTION_IN_PROGRESS' // 409: 같은 대상에 끝나지 않은 실행이 있다(T-10 · #595)
  | 'INCIDENT_NOT_RESOLVABLE' // 409
  | 'TENANT_NOT_FOUND' // 404
  | 'TENANT_ACCOUNT_CONFLICT' // 409 — 같은 AWS 계정의 테넌트가 이미 있다
  | 'TENANT_ONBOARDING_UNAVAILABLE' // 503 — 온보딩 링크 설정(템플릿 URL · 플랫폼 주체)이 없다
  | 'TENANT_STATE_CONFLICT' // 409 — 허용되지 않은 전이 · ACTIVE가 아닌 고객으로 초대 · 재발송
  | 'TENANT_SUSPENDED' // 409 — 정지 고객 사용자의 관리 쓰기 · 정지 자산의 새 실행·종료(플랫폼 종료는 허용)
  | 'AUTH_REQUIRED' // 401 — 세션 없음 · 만료 · 회수
  | 'AUTH_FAILED' // 401 — 이메일 · 비밀번호 불일치
  | 'AUTH_CODE_INVALID' // 401 — TOTP · 이메일 · 재설정 코드 불일치(같은 단계에서 다시 낼 수 있다)
  | 'AUTH_FLOW_EXPIRED' // 401 — 처음부터 다시 로그인
  | 'AUTH_STEP_CONFLICT' // 409
  | 'AUTH_PASSWORD_POLICY' // 422 — 새 비밀번호가 앱 또는 User Pool 정책 위반
  | 'AUTH_ORIGIN_REJECTED' // 403
  | 'AUTH_FORBIDDEN' // 403 — 계정 종류 · 역할이 이 요청을 허용하지 않는다(VIEWER의 실행 · 종료, 관리자 외 사용자 관리, 격리 전 고객사 계정의 업무 API)
  | 'ACCOUNT_NOT_PROVISIONED' // 403 — 앱 사용자 없음 또는 소속 · 플랫폼 권한 미지정
  | 'ACCOUNT_DISABLED' // 403
  | 'AUTH_EMAIL_DELIVERY_FAILED' // 503
  | 'AUTH_RATE_LIMITED' // 429
  | 'AUTH_PROVIDER_UNAVAILABLE' // 503
  | 'USER_NOT_FOUND' // 404 — 관리 범위 안의 고객사 사용자 없음(#492)
  | 'GROUP_NOT_FOUND' // 404 — 없는 그룹(#572 2번)
  | 'GROUP_NAME_CONFLICT' // 409 — 같은 이름의 그룹이 이미 있다(#572 2번)
  | 'USER_STATE_CONFLICT' // 409 — 고객사별 마지막 활성 ADMIN · 중복 초대 · 상태 충돌(#492)
  | 'SIGNUP_REQUEST_APPROVAL_REQUIRED' // 409 — 승인은 AWS 계정 ID·리전을 받는 전용 approve 경로로 요청
  | 'REPORT_DRAFT_TOO_LARGE' // 413: 신고 초안 입력 또는 파일이 크기 상한을 넘음
  | 'REPORT_DRAFT_MODEL_UNAVAILABLE' // 503: 모델 미연결 또는 일시 장애
  | 'REPORT_DRAFT_GENERATION_FAILED' // 502: 생성 또는 출력 검증 실패
  | 'REPORT_DRAFT_NOT_FOUND' // 404 — 보관된 신고 초안 없음 또는 만료
  | 'REPORT_DRAFT_SUPERSEDED' // 409 — 더 최신 기준의 신고 초안이 저장됨
  | 'REQUEST_VALIDATION_FAILED' // 422
  | 'INTERNAL_ERROR'; // 500

export interface ErrorDetail {
  code: ErrorCode;
  message: string;
  request_id: string;
}

/** 오류 봉투 — 최상위 키는 "error" 하나뿐이다. */
export interface ErrorResponse {
  error: ErrorDetail;
}

/* ───────────────────────────── runbooks.py ───────────────────────────── */

/** 확정 Action Whitelist 10종 = 본편 7종(ADR-0002) + 롤백 3종(ADR-0004). */
export const RUNBOOK_IDS = [
  // 본편 7종 — AI 추천 가능
  'RUNBOOK_EC2_ISOLATE',
  'RUNBOOK_NACL_ADD_DENY',
  'RUNBOOK_NACL_RESTORE',
  'RUNBOOK_SG_DELETE_ISOLATED',
  'RUNBOOK_EC2_RIGHTSIZING',
  'RUNBOOK_EC2_ENABLE_AUTOSCALING',
  'RUNBOOK_EBS_DELETE_UNATTACHED',
  // 롤백 3종 — 실행 허용, AI 추천 불가
  'RUNBOOK_EC2_UNISOLATE',
  'RUNBOOK_SG_RECREATE',
  'RUNBOOK_EC2_REVERT_SIZE',
] as const;

export type RunbookId = (typeof RUNBOOK_IDS)[number];

/** 롤백 3종 — recommendations에 올 수 없고 available_recovery_runbook_ids에만 온다. */
export const ROLLBACK_RUNBOOK_IDS = [
  'RUNBOOK_EC2_UNISOLATE',
  'RUNBOOK_SG_RECREATE',
  'RUNBOOK_EC2_REVERT_SIZE',
] as const;

export type RollbackRunbookId = (typeof ROLLBACK_RUNBOOK_IDS)[number];

/** AI 추천 가능 = 본편 7종 (ADR-0004 정책 ②). */
export type AiRecommendableRunbookId = Exclude<RunbookId, RollbackRunbookId>;

/* ────────────────────────────── assets.py ────────────────────────────── */

export const COLLECTION_STATUSES = [
  'NOT_COLLECTED',
  'COLLECTING',
  'READY',
  'PARTIAL',
  'FAILED',
] as const;

export type CollectionStatus = (typeof COLLECTION_STATUSES)[number];

export type AssetType =
  | 'EC2'
  | 'SG'
  | 'NACL'
  | 'EBS'
  | 'AUTO_SCALING_GROUP'
  | 'LAUNCH_TEMPLATE'
  | 'ALB_TARGET_GROUP';

/** PRIMARY = EC2·SG, RUNBOOK_SUPPORT = 나머지 5종. */
export type ResourceRole = 'PRIMARY' | 'RUNBOOK_SUPPORT';

export type EvaluationStatus =
  | 'NOT_APPLICABLE'
  | 'PENDING'
  | 'COMPLETED'
  | 'FAILED';

export type Verdict = 'COST_CANDIDATE' | 'THREAT' | 'UNUSED' | 'SKIP';

export type SkipReasonCode =
  | 'SKIP_INSUFFICIENT_DATA'
  | 'SKIP_PROD_PROTECTED'
  | 'SKIP_LOW_UTIL'
  | 'SKIP_WHITELISTED'
  | 'SKIP_ACTIVE'
  | 'SKIP_UNSUPPORTED_STATE';

export type RelationType =
  | 'SECURED_BY' // EC2 → SG
  | 'ATTACHED_TO' // EC2 → EBS
  | 'MEMBER_OF' // EC2 → Auto Scaling Group
  | 'USES' // ASG → Launch Template
  | 'REGISTERED_IN' // EC2 → ALB Target Group
  | 'PROTECTED_BY'; // EC2 → NACL

export interface OpenPortRule {
  protocol: string;
  from_port: number | null;
  to_port: number | null;
  ipv6: boolean;
}

export interface Ec2Spec {
  instance_type: string | null;
  availability_zone: string | null;
  vpc_id: string | null;
  subnet_id: string | null;
  private_ip: string | null;
  /** 자산 태그. 태그가 없으면 빈 객체다(null 아님). */
  tags: Record<string, string>;
}

export interface SgSpec {
  description: string | null;
  vpc_id: string | null;
  attached: boolean;
  open_to_world: OpenPortRule[];
  /** #359 이전에 적재된 행은 재수집 전까지 빈 객체로 온다. */
  tags: Record<string, string>;
}

export interface NaclSpec {
  vpc_id: string | null;
  is_default: boolean;
  associated_subnet_ids: string[];
}

export interface EbsSpec {
  volume_type: string | null;
  size_gib: number | null;
  availability_zone: string | null;
  encrypted: boolean | null;
  attached_instance_ids: string[];
}

export interface AsgSpec {
  min_size: number;
  max_size: number;
  desired_capacity: number;
  health_check_type: string | null;
}

export interface LaunchTemplateSpec {
  latest_version: number | null;
  default_version: number | null;
}

export interface AlbTargetGroupSpec {
  protocol: string | null;
  port: number | null;
  target_type: string | null;
  health_check_path: string | null;
}

export type AssetSpec =
  | Ec2Spec
  | SgSpec
  | NaclSpec
  | EbsSpec
  | AsgSpec
  | LaunchTemplateSpec
  | AlbTargetGroupSpec;

export interface AssetRelationship {
  relation_type: RelationType;
  target_arn: string;
}

interface AssetItemBase {
  arn: string;
  resource_id: string;
  resource_role: ResourceRole;
  name: string | null;
  account_id: string;
  region: string;
  state: string | null;
  relationships: AssetRelationship[];
  evaluation_status: EvaluationStatus;
  /** EC2 전용 0~100 정수(소수 금지). EC2 외 자산·미완료 판정에서는 항상 null. */
  health_score: number | null;
  verdict: Verdict | null;
  skip_reason_code: SkipReasonCode | null;
  collected_at: IsoDateTime;
}

/** asset_type이 spec 모델을 결정한다(서버가 강제) — 판별 유니온으로 미러링. */
type AssetItemOf<T extends AssetType, S extends AssetSpec> = AssetItemBase & {
  asset_type: T;
  spec: S;
};

export type AssetItem =
  | AssetItemOf<'EC2', Ec2Spec>
  | AssetItemOf<'SG', SgSpec>
  | AssetItemOf<'NACL', NaclSpec>
  | AssetItemOf<'EBS', EbsSpec>
  | AssetItemOf<'AUTO_SCALING_GROUP', AsgSpec>
  | AssetItemOf<'LAUNCH_TEMPLATE', LaunchTemplateSpec>
  | AssetItemOf<'ALB_TARGET_GROUP', AlbTargetGroupSpec>;

/**
 * 이번 수집에서 **조회 자체를 못 한** 자산 유형. `items`에 그 유형이 0건인 것만으로는
 * "원래 없다"와 "못 가져왔다"가 구분되지 않아 계약이 따로 싣는다.
 */
export interface UncollectedAssetType {
  asset_type: AssetType;
  /** AWS 오류 코드(`AccessDenied`·`InternalFailure` 등) 또는 예외 클래스명. 번역하지 않고 원문 노출. */
  reason_code: string;
}

export interface AssetsResponse {
  collection_status: CollectionStatus;
  last_collected_at: IsoDateTime | null;
  items: AssetItem[];
  /**
   * **비어 있다고 전부 성공했다는 뜻은 아니다** — 서버가 원인을 유형으로 환원하지 못하면
   * 지어내는 대신 비워 둔다. 그 경우에도 `collection_status`는 PARTIAL·FAILED로 남는다.
   */
  uncollected: UncollectedAssetType[];
}

/* ───────────────────────────── actions.py ───────────────────────────── */

/**
 * 실행 상태 7종 = SSOT 4종 + 복구 최종 결과 2종 + 결과 확인 불가 1종(#249).
 * ROLLED_BACK·ROLLBACK_FAILED·UNVERIFIED는 원본 Execution에만 기록되고,
 * 롤백 자식 Execution은 IN_PROGRESS → SUCCESS | FAILED만 쓴다.
 * FAILED(AWS 변경 없음)와 ROLLBACK_FAILED(AWS 변경된 채 복구 실패·CRITICAL)를 UI에서 합치지 말 것.
 */
export type ExecutionStatus =
  | 'IN_PROGRESS'
  | 'SUCCESS'
  | 'FAILED'
  | 'ROLLBACK_INITIATED'
  | 'ROLLED_BACK'
  | 'ROLLBACK_FAILED'
  /**
   * 결과 확인 불가 — AWS 조회 실패로 종료 판정을 내리지 못한 채 재시도를 소진했다(#249).
   * 자동 원복하지 않았고 관제자 확인이 남았다. 종료 상태이며 관제자 복구가 열린다.
   */
  | 'UNVERIFIED';

/** 요청은 3필드만 — Target ARN·AWS 파라미터는 보내지 않는다(extra=forbid). */
export interface ExecuteActionRequest {
  incident_id: string;
  runbook_id: RunbookId;
  idempotency_key: string;
}

/** 202 Accepted(신규 예약) / 200 OK(같은 Key 재요청) 공통 응답 본문. */
export interface ExecuteActionResponse {
  execution_id: string;
  status: ExecutionStatus;
  updated_at: IsoDateTime;
}

/* ──────────────────────────── incidents.py ──────────────────────────── */

export const INCIDENT_CATEGORIES = ['FINOPS', 'SECOPS'] as const;
export type IncidentCategory = (typeof INCIDENT_CATEGORIES)[number];

export const INCIDENT_STATUSES = [
  'ANALYZING',
  'AWAITING_APPROVAL',
  'ACTION_IN_PROGRESS',
  /** 조치가 끝났고 관제자 종료 판단만 남음 — 남은 제안·진행 중 실행 없음 (#240). */
  'AWAITING_CLOSURE',
  'RESOLVED',
  'FAILED',
] as const;
export type IncidentStatus = (typeof INCIDENT_STATUSES)[number];

export const RISK_LEVELS = ['HIGH', 'MEDIUM', 'LOW'] as const;
export type RiskLevel = (typeof RISK_LEVELS)[number];

/** SSOT 3단계 위험 대응 — 실제 적용된 현재 대응 경로. */
export const RESPONSE_MODES = [
  'PRE_MITIGATION_0_5S',
  'AGENT_WAIT',
  'TIMEOUT_ISOLATION_1M',
] as const;

export type ResponseMode = (typeof RESPONSE_MODES)[number];

/**
 * 자동 발동(High 선차단·Medium 1분 격리)이 막힌 이유. 정지가 아니면 사람의 승인이 필요하다(#521).
 * `TENANT_SUSPENDED`: 테넌트가 정지됐다 — 플랫폼이 그 계정에 새로 들어가지 않는다(T-4 · #533).
 * `AUTO_ACTION_DISABLED`: 테넌트가 자동 조치를 껐거나, 그 발동을 정한 시각이 다시 켠 시각 이전이다.
 * `THREAT_TYPE_NOT_ELIGIBLE`: 위협 유형 자체가 자동 발동 대상이 아니다.
 * `PROTECTED_TAG`: 보호 태그에 해당하거나, 보호 판정으로 이미 타임아웃 감시에서 제외됐다.
 * `WAIT_NOT_STARTED`: 승인 후보는 있지만 자동 격리 응답 기한이 시작되지 않았다.
 * 정지 → 위협 유형 제외 → 자동 조치 끄기 → 보호 태그 → 기한 미시작 순으로 안내한다.
 */
export const AUTO_ISOLATION_BLOCKS = [
  'TENANT_SUSPENDED', 'AUTO_ACTION_DISABLED', 'THREAT_TYPE_NOT_ELIGIBLE', 'PROTECTED_TAG',
  'WAIT_NOT_STARTED',
] as const;
export type AutoIsolationBlock = (typeof AUTO_ISOLATION_BLOCKS)[number];

/**
 * 절감 예상의 결과 상태. **`ESTIMATED`만 금액이 있다** — `UNAVAILABLE`·`INVALID`는
 * `amount`가 null이고, 화면은 그 둘을 0원으로 그리지 않는다(0원은 "절감이 없다"는 단언이다).
 */
export type SavingsStatus = 'ESTIMATED' | 'UNAVAILABLE' | 'INVALID';

/**
 * 미산출 사유. `MODEL_UNAVAILABLE`은 모델이 못 낸 것이고 나머지 셋은 서버가 계약 위반으로
 * 버린 것이다 — 화면은 둘을 같은 말로 덮지 않는다.
 */
export type SavingsReason =
  | 'MODEL_UNAVAILABLE'
  | 'MISSING_ESTIMATE'
  | 'INVALID_ESTIMATE'
  | 'CONTEXT_MISMATCH';

/**
 * 비교 가정. 서버가 **고정 리터럴**로 싣는다 — 730시간·Linux·공유 테넌시·온디맨드의
 * 인스턴스 컴퓨팅 비용만 비교한다는 뜻이고, `pricing_source`가 `MODEL_KNOWLEDGE`인 것은
 * 단가가 **AI 추정**이라는 표시다(AWS Cost Explorer·Price List가 아니다).
 */
export interface SavingsAssumptions {
  hours: number;
  operating_system: string;
  tenancy: string;
  purchase_option: string;
  included_cost: string;
  pricing_source: 'MODEL_KNOWLEDGE';
}

/** 추정 근거. `explanation`은 서버가 쓴 문장이다(`explanation_source = SERVER_TEMPLATE`). */
export interface SavingsBasis {
  target_arn: string;
  region: string;
  current_instance_type: string;
  target_instance_type: string;
  /** USD/시간. 계약이 소수점 6자리 **문자열**로 직렬화한다 — 부동소수 오차를 옮기지 않으려고. */
  current_hourly_rate: string;
  target_hourly_rate: string;
  assumptions: SavingsAssumptions;
  explanation: string;
  explanation_source: 'SERVER_TEMPLATE';
}

/**
 * RIGHTSIZING 조치 1건의 **AI 참고 추정**. 실제 청구액이 아니다(#347) — 화면은 금액 옆에
 * 그 사실을 반드시 함께 적는다. AWS Cost Explorer 연동이 아니라 모델 추정 단가 × 730시간이다.
 */
export interface AiSavingsEstimate {
  status: SavingsStatus;
  currency: 'USD';
  period: 'MONTH';
  /** 월 절감 예상액. `ESTIMATED`가 아니면 null이다. 계약이 소수점 2자리 **문자열**로 싣는다. */
  amount: string | null;
  basis: SavingsBasis | null;
  /** 미산출 사유. `ESTIMATED`면 null이다. */
  reason: SavingsReason | null;
}

/** GuardDuty 원문 한 칸의 읽힘 상태. false도 RECORDED 값이다. */
export type GuardDutyFact<T> =
  | { status: 'RECORDED'; value: T; source_value?: null }
  | { status: 'ABSENT' | 'INVALID'; value?: null; source_value?: null }
  | { status: 'UNRECOGNIZED'; value?: null; source_value: string };

/** packages/schemas/guardduty.py — 같은 탐지 스냅샷에서 수집한 사실이며 대응 판단이 아니다. */
export interface GuardDutyActivity {
  resource_role: GuardDutyFact<'ACTOR' | 'TARGET'>;
  action_type: GuardDutyFact<string>;
  connection_direction: GuardDutyFact<'INBOUND' | 'OUTBOUND' | 'UNKNOWN'>;
  remote_ip: GuardDutyFact<string>;
  blocked: GuardDutyFact<boolean>;
}

export type IsolationRecommendationReason =
  | 'GUARDDUTY_SSH_BRUTE_FORCE_ACTOR'
  | 'TARGET_ADDRESS_NOT_PROVIDED'
  | 'RESOURCE_ROLE_TARGET'
  | 'RESOURCE_ROLE_UNKNOWN'
  | 'RESOURCE_ROLE_NOT_CAPTURED'
  | 'FINDING_TYPE_NOT_COVERED'
  | 'DIRECTION_NOT_CONFIRMED'
  | 'DIRECTION_CONFLICT'
  | 'EVIDENCE_TARGET_MISMATCH';

/** 후보 생성 시 저장된 서버 판단. 표시할 때 사실에서 다시 계산하지 않는다. */
export interface IsolationRecommendationBasis {
  origin: 'SERVER_RULE';
  rule_id: 'PROTECTED_EC2_ISOLATION';
  rule_version: 1;
  classification: 'CONDITIONALLY_RECOMMENDED' | 'OPERATOR_JUDGEMENT_REQUIRED';
  reason_code: IsolationRecommendationReason;
  evaluated_at: IsoDateTime;
}

export interface RecommendationEvidence {
  evidence_id: string;
  target_arn: string;
  finding_id: string;
  finding_type: string;
  resource_type: string;
  first_seen_at: IsoDateTime;
  last_seen_at: IsoDateTime;
  activity: GuardDutyActivity | null;
}

export interface RecommendationItem {
  runbook_id: AiRecommendableRunbookId;
  target_arn: string;
  /** 화면 표시 전용 — 실행 요청에 되돌려 보내지 않는다. */
  display_parameters: Record<string, string>;
  /** RIGHTSIZING 조치에만 실린다. 그 밖의 런북에서는 null이다. */
  ai_savings_estimate: AiSavingsEstimate | null;
  /** NACL_RESTORE의 시스템 해제 예정 시각(UTC). 지난 시각도 해제 성공을 뜻하지 않는다. */
  expires_at?: string | null;
  /** 이 후보가 참조하는 저장 증거. 과거 응답·fixture에서 생략될 수 있다. */
  evidence_ids?: string[];
  /** 부재는 저장된 판단 없음이며 긍정 추천으로 해석하지 않는다. */
  recommendation_basis?: IsolationRecommendationBasis | null;
  recommendation_evidence?: RecommendationEvidence | null;
}

/**
 * 판정 불가 보류 기록(#249) — AWS에 물어보지 못해 실행 결과를 확정하지 못한 이력.
 * 실행 `status`가 IN_PROGRESS면 재시도 중, UNVERIFIED·FAILED면 재시도를 소진한 것이다.
 * `reason_code`는 가드레일 ④와 같은 사유 코드 표(`PRECHECK_*`)다.
 */
export interface ExecutionVerificationHold {
  reason_code: string;
  /** 누적 조회 실패 횟수(첫 실패 포함). */
  attempts: number;
  first_failed_at: IsoDateTime;
  last_failed_at: IsoDateTime;
}

export interface ExecutionSummaryItem {
  execution_id: string;
  runbook_id: RunbookId;
  status: ExecutionStatus;
  /** 관제자 복구 조치 — 롤백 3종만 온다. */
  available_recovery_runbook_ids: RollbackRunbookId[];
  /** 키는 항상 오고, 보류가 없으면 null. UNVERIFIED면 반드시 있고 SUCCESS·ROLLBACK_INITIATED에는 오지 않는다(#249). */
  verification_hold: ExecutionVerificationHold | null;
  /** 실행 행 생성(예약) 시각. AWS 조치의 실제 시작 시각이 아니다. */
  created_at: IsoDateTime;
  /** 기록된 완료 시각. null은 기록 부재이며 결과는 status로 판정한다. */
  finished_at: IsoDateTime | null;
  /** 원복의 원 실행 ID. null은 원 실행 부재이며 값이 있어도 원복 성공은 아니다. */
  parent_execution_id: string | null;
  updated_at: IsoDateTime;
}

/**
 * SSH 무차별 대입에서 **관측된** 공격자 IP. 대상은 인시던트의 `subject_arn`(그 EC2)이다.
 */
export interface SshBruteForceThreatContext {
  event_type: 'SSH_BRUTE_FORCE';
  source_ip: string;
}

/**
 * 보안 그룹 인그레스가 **허용한** 대역. 관측된 공격자 IP가 아니다 — `0.0.0.0/0`은 "전부 열려
 * 있다"는 뜻이지 누가 들어왔다는 뜻이 아니라, 화면은 두 값을 같은 말로 덮지 않는다.
 * 대상은 인시던트의 `subject_arn`(그 보안 그룹)이다.
 */
export interface OpenIpThreatContext {
  event_type: 'OPEN_IP';
  exposed_cidr: string;
}

/** `event_type`이 판별자다 — 위협 유형마다 싣는 값의 **의미**가 달라 한 필드로 합치지 않았다. */
export type ThreatContext = SshBruteForceThreatContext | OpenIpThreatContext;

/** 목록 항목 — 상세(IncidentResponse)의 부분집합. */
export interface IncidentListItem {
  incident_id: string;
  /** nullable·빈 문자열 금지. null이면 category 표시명 + ARN 축약으로 fallback. */
  title: string | null;
  subject_arn: string;
  category: IncidentCategory;
  status: IncidentStatus;
  /** FINOPS는 위험도 2필드·response_mode 전부 null. */
  initial_risk_level: RiskLevel | null;
  reviewed_risk_level: RiskLevel | null;
  response_mode: ResponseMode | null;
  /**
   * 저장된 위협 관측 1건에서 파생하는 문맥(#362 · PR #374). AI 분석 상태·근거 인용 여부와
   * 무관하게 실린다 — 분석 중이거나 실패해도 "어디서 들어왔나"는 남는다.
   *
   * **null은 문맥 부재이지 위협 없음 판정이 아니다.** FINOPS는 언제나 null이고, SECOPS도
   * 위협 연결 누락·대상 불일치·값 오류로 조회할 문맥이 없으면 null이다.
   */
  threat_context: ThreatContext | null;
  /** 저장된 SECOPS 분석 결과(PR #386). FINOPS는 언제나 null. */
  analysis_result: AnalysisResult | null;
  created_at: IsoDateTime;
  updated_at: IsoDateTime;
}

/**
 * 종료 처리 시 관제자가 남기는 판단. 추가 조치 없는 종료는 조치 성공을 뜻하지 않는다.
 * 모달의 다른 선택지 `과잉이었다`는 종료 값이 아니라 복구 실행으로 넘어가는 트리거라
 * 이 API에 도달하지 않는다(§4.6 · packages/schemas/api/incidents.py `ResolutionJudgement`).
 */
export const RESOLUTION_JUDGEMENTS = ['JUSTIFIED', 'NO_FURTHER_ACTION'] as const;
export type ResolutionJudgement = (typeof RESOLUTION_JUDGEMENTS)[number];

/* ──────────────────────── analysis.py · guardrails.py ──────────────────────── */

/**
 * 조치 후보 없는 유효한 진단은 `NO_PROPOSAL`이다. 기존 `NO_ACTION_AVAILABLE`도 조회를 지원한다.
 * 서버의 자동 조치 부재는 `no_action_reason`으로 분석 성공·실패와 독립해서 전달한다.
 */
export type AnalysisResultStatus =
  | 'PENDING' | 'IN_PROGRESS' | 'PROPOSALS_GENERATED' | 'NO_PROPOSAL'
  | 'GUARDRAIL_REJECTED' | 'FAILED' | 'NO_ACTION_AVAILABLE' | 'UNAVAILABLE';

/** 서버가 제공할 자동 조치가 없는 이유. 조치 불필요·위협 해소 판정이 아니다. */
export type AnalysisNoActionReason =
  | 'NO_ACTION_AVAILABLE'
  | 'SOURCE_ADDRESS_UNSUPPORTED'
  | 'NACL_TARGET_UNAVAILABLE';

/** 분석 호출이 FAILED로 닫힌 사유 코드(analysis.py `AnalysisFailureReason`). */
export type AnalysisFailureReason =
  // 모델 호출
  // MODEL_REJECTED는 인증·요청 거절 또는 과거 refusal로, 실제 모델 거부를 확정하지 않는다.
  | 'MODEL_REJECTED'
  | 'MODEL_REFUSAL'
  | 'MODEL_CONTRACT_VIOLATION'
  | 'MODEL_UNAVAILABLE'
  | 'INSUFFICIENT_EVIDENCE'
  // 후보
  | 'RUNBOOK_NOT_OFFERED'
  | 'TARGET_NOT_ALLOWED'
  | 'SERVER_PARAMETER_UNAVAILABLE'
  | 'CANDIDATE_CONTRACT_VIOLATION'
  | 'OUTPUT_CONTRACT_VIOLATION'
  | 'DECISION_MISMATCH'
  // 서버 검증
  | 'EVIDENCE_NOT_IN_INPUT'
  | 'REVIEWED_RISK_MISMATCH'
  | 'SERVER_VALUE_MISMATCH'
  | 'SSH_DENY_PARAMETER_MISMATCH'
  | 'UNSTORABLE_VALUE'
  // 입력 — 모델 호출 전
  | 'GRAPH_INPUT_UNAVAILABLE'
  | 'NO_ACTION_AVAILABLE'
  | 'SOURCE_ADDRESS_UNSUPPORTED'
  // 회수 — IN_PROGRESS 회수 횟수가 재분석 상한에 닿음
  | 'ANALYSIS_RETRY_EXHAUSTED';

/** 4단계 가드레일. 실행 순서도 이 순서다. */
export type GuardrailStep =
  | 'SCHEMA_CHECK'
  | 'ACTION_WHITELIST'
  | 'ARN_MATCH'
  | 'AWS_DRY_RUN';

/** 단계별 거절 사유 코드. 앞의 접두어가 걸린 단계를 가리킨다. */
export type GuardrailReasonCode =
  // ① Schema Check
  | 'SCHEMA_INVALID_PAYLOAD'
  // ② Action Whitelist
  | 'WHITELIST_UNKNOWN_RUNBOOK'
  | 'WHITELIST_NOT_AI_RECOMMENDABLE'
  | 'WHITELIST_NOT_ROLLBACK_RUNBOOK'
  | 'WHITELIST_NOT_AUTO_ISOLATION_RUNBOOK'
  // ③ ARN Match
  | 'ARN_TARGET_NOT_MANAGED'
  // ④ AWS Dry-Run
  | 'PRECHECK_UNAUTHORIZED'
  | 'PRECHECK_TARGET_NOT_FOUND'
  | 'PRECHECK_INVALID_STATE'
  | 'PRECHECK_NOT_IMPLEMENTED'
  | 'PRECHECK_PARAM_INVALID'
  | 'PRECHECK_AWS_ERROR';

/** 가드레일에서 거절된 런북 하나. 어느 단계에서 왜 막혔는지를 싣는다. */
export interface GuardrailRejection {
  runbook_id: RunbookId;
  failed_step: GuardrailStep;
  reason_code: GuardrailReasonCode | null;
}

/** 모델 원문·내부 예외·AWS 응답은 싣지 않는다. */
export interface AnalysisResult {
  status: AnalysisResultStatus;
  guardrail_rejections: GuardrailRejection[];
  /** 분석 실패 사유. 기존 `NO_ACTION_AVAILABLE` 기록의 조치 없음 사유도 보존한다. */
  failure_reason: AnalysisFailureReason | null;
  /** 분석 실패 사유와 독립. 이전 응답은 필드가 없거나 null일 수 있다. */
  no_action_reason?: AnalysisNoActionReason | null;
}

export interface IncidentResponse extends IncidentListItem {
  /** 저장된 SECOPS 분석 결과. 종료나 제안 소진으로 바뀌지 않는다. */
  analysis_result: AnalysisResult | null;
  /** 저장된 진단 요약 3줄. 추천 유무와 독립이며, 저장된 요약이 없으면 빈 배열. */
  summary_lines: string[];
  evidence_ids: string[];
  recommendations: RecommendationItem[];
  executions: ExecutionSummaryItem[];
  /**
   * 종료 판단과 그 시각. **상세 전용**이라 목록 10필드에는 없다.
   * `status`가 `RESOLVED`인 것과 동시에 채워지고 그 전에는 둘 다 null이며,
   * 관제자 복구 접수로 재개되면 다시 null이 된다(ADR-0004).
   */
  resolution: ResolutionJudgement | null;
  resolution_note: string | null;
  resolved_at: IsoDateTime | null;
  /**
   * 자동 발동이 지금 막혀 있으면 그 이유, 아니면 null(**상세 전용** · #521). 값이 있으면 「실행 예정」·
   * 「1분 안에… 자동으로 격리」 안내는 틀린 말이다. 자동 발동 대상이 아닌 건도 null이고(대상인지는
   * `response_mode`·`status`로 가른다), FINOPS는 늘 null이다. 테넌트 설정이 바뀌어도 이벤트가 없어
   * 다시 읽을 때까지 낡을 수 있다.
   */
  auto_isolation_block: AutoIsolationBlock | null;
}

/** 목록 봉투 — 페이지네이션 필드는 Post-MVP. */
export interface IncidentsResponse {
  items: IncidentListItem[];
}

/* ─────────────────────────────── ws.py ─────────────────────────────── */
/* WS 이벤트 봉투. 계약 경로는 `/api/v1/ws`이고 REST와 같은 오리진에 붙는다(#168 · `routers/ws.py`). */

/**
 * 열린 소켓의 세션이 만료 · 회수되면 서버가 이 코드로 닫는다(reason `AUTH_REQUIRED`, #492 PR 2).
 * 재연결해도 붙지 않으므로 재시도하지 않고 로그인으로 보낸다. 세션 없이 연 핸드셰이크 거부는 브라우저에 1006으로 보인다.
 */
export const WS_CLOSE_AUTH_REQUIRED = 4401;

export type WsEventType =
  | 'INCIDENT_CREATED'
  | 'INCIDENT_UPDATED'
  | 'EXECUTION_UPDATED';

export interface IncidentEventData {
  incident_id: string;
}

/** `INCIDENT_CREATED`만 트랙을 함께 싣는다 — 받자마자 알림 제목을 트랙별로 고른다. */
export interface IncidentCreatedData {
  incident_id: string;
  category: IncidentCategory;
}

export interface ExecutionEventData {
  incident_id: string;
  execution_id: string;
  status: ExecutionStatus;
  updated_at: IsoDateTime;
}

/** 같은 event_id 재수신은 무시(수신 측 멱등 키). 재연결 시 replay 없음 — REST 재조회로 복구. */
export type WsEvent =
  | {
      event_id: string;
      event_type: 'INCIDENT_CREATED';
      occurred_at: IsoDateTime;
      data: IncidentCreatedData;
    }
  | {
      event_id: string;
      event_type: 'INCIDENT_UPDATED';
      occurred_at: IsoDateTime;
      data: IncidentEventData;
    }
  | {
      event_id: string;
      event_type: 'EXECUTION_UPDATED';
      occurred_at: IsoDateTime;
      data: ExecutionEventData;
    };

/* ───────────────────────────── metrics.py ───────────────────────────── */
/* GET /api/v1/metrics/timeseries — 대시보드 시계열 6축(CPU · SG 개방 · 네트워크 · 자산 현황 ·
   자산 수 · 위협 이벤트). 축마다 상태를 따로 받는다: CPU·네트워크는 CloudWatch를 그 자리에서
   부르고, 나머지는 적재된 판정·수집·이벤트 이력을 읽는다. */

/** 축 하나의 조회 결과. `UNAVAILABLE`이면 데이터는 비고 `reason_code`가 원인을 싣는다. */
export type AxisStatus = 'READY' | 'UNAVAILABLE';

export interface TimeseriesPoint {
  at: IsoDateTime;
  value: number;
}

/** EC2 한 대의 CPU 곡선. `name`은 Name 태그가 없으면 null — 화면은 `resource_id`로 대신한다. */
export interface CpuSeries {
  arn: string;
  resource_id: string;
  name: string | null;
  points: TimeseriesPoint[];
}

/** 축 1. 값은 CloudWatch 원계열이다 — 적재된 하루 롤링 평균(`metric_summaries`)이 아니다. */
export interface CpuAxis {
  status: AxisStatus;
  period_seconds: number | null;
  window_start: IsoDateTime | null;
  window_end: IsoDateTime | null;
  /** Rule Evaluator의 저활성 임계치. 임계선 값을 서버가 싣는다 — FE가 상수를 갖지 않는다. */
  idle_cpu_avg_threshold: number | null;
  series: CpuSeries[];
  reason_code: string | null;
}

/**
 * EC2 한 대의 네트워크 처리량 곡선. **In·Out이 한 자산 안에 짝으로 온다** — 화면이 두 방향을
 * 겹쳐 그려야 "받기만 하는가"가 읽히기 때문이다.
 *
 * 값의 단위는 **period당 바이트 총량**이다(CloudWatch `Sum`) — 표본값이 그 표본 구간에 오간
 * 바이트라, period 안에 표본이 여럿이면 합계만이 그 구간의 총량이 된다. 초당 처리량으로 읽으려면
 * 축의 `period_seconds`로 나눈다 — 나누는 쪽이 화면인 것은 서버가 관측값을 가공하지 않기 때문이다.
 */
export interface NetworkSeries {
  arn: string;
  resource_id: string;
  name: string | null;
  in_points: TimeseriesPoint[];
  out_points: TimeseriesPoint[];
}

/**
 * 축 3. CPU와 원천은 같은 CloudWatch지만 **호출이 갈려 있어 상태도 따로 온다** — 쿼리가
 * 인스턴스당 2개 더 붙는 쪽이라 이 축만 한도에 걸리는 경우가 있다.
 */
export interface NetworkAxis {
  status: AxisStatus;
  period_seconds: number | null;
  window_start: IsoDateTime | null;
  window_end: IsoDateTime | null;
  series: NetworkSeries[];
  reason_code: string | null;
}

/** 축 2. `value` = 그 회차에 `THREAT` 판정을 받은 SG 수(default SG는 화이트리스트로 빠진다). */
export interface SgExposureAxis {
  status: AxisStatus;
  points: TimeseriesPoint[];
  reason_code: string | null;
}

/**
 * 시간 칸 하나의 자산 현황 — 그 회차에 판정 행이 남은 자산을 판정별로 센 값.
 * `judged`는 아래 다섯 값의 합이다(서버 불변식) — 화면이 다시 더하지 않는다.
 */
export interface AssetStatusPoint {
  at: IsoDateTime;
  judged: number;
  threat: number;
  cost_candidate: number;
  unused: number;
  /** 정상·제외. */
  skip: number;
  /** verdict가 없는 판정 행 — 판정 대기·실패다. `skip`과 축이 달라 합치지 않는다. */
  undecided: number;
}

/**
 * 축 4. 판정 대상 자산(EC2·SG·EBS)의 판정별 건수 추이. 원천은 축 2와 같은 회차별 Rule 판정
 * 이력이다 — 자산 행은 회차마다 덮어써 이력이 없어, NACL 등 판정 비대상은 이 축에 없다.
 */
export interface AssetStatusAxis {
  status: AxisStatus;
  points: AssetStatusPoint[];
  reason_code: string | null;
}

/**
 * 시간 칸 하나의 자산 수 — 그 칸의 수집 회차가 **관측한** 유형별 건수(리전 합산).
 * `counts`에 없는 유형은 그 칸에서 관측하지 못한 것이다(0건과 다르다). `total`은 `counts`의 합(서버 불변식).
 */
export interface AssetInventoryPoint {
  at: IsoDateTime;
  total: number;
  counts: Partial<Record<AssetType, number>>;
}

/**
 * 축 5. 전 유형의 자산이 회차마다 몇 건 있었나 — "내 자산이 늘었나 줄었나"(2026-09-29).
 * 원천은 수집 회차가 마감 때 남기는 유형별 건수라, 그 기록이 생기기 전 회차는 점이 없다.
 */
export interface AssetInventoryAxis {
  status: AxisStatus;
  points: AssetInventoryPoint[];
  reason_code: string | null;
}

/**
 * 위협 이벤트 유형 — packages/schemas/events.py `ThreatEventType`과 같은 값이다. 인시던트 `threat_context.event_type`은
 * 이 가운데 OPEN_IP · SSH_BRUTE_FORCE이고, GuardDuty 탐지(#588 C)의 인시던트는 `threat_context`가 null이다.
 */
export type ThreatEventKind = 'OPEN_IP' | 'SSH_BRUTE_FORCE' | 'GUARDDUTY_FINDING';

/**
 * 축 6 한 칸에 **발생한** 위협 이벤트 수. 0건 유형은 키가 없다. `total`은 `counts`의 합(서버 불변식).
 */
export interface ThreatEventPoint {
  at: IsoDateTime;
  total: number;
  counts: Partial<Record<ThreatEventKind, number>>;
}

/**
 * 축 6. 위협 이벤트 발생 추이(2026-09-30). 축 4 `threat`(판정 상태량)와 겹쳐 「전체 위협 추이」로 그린다.
 * **다른 축과 달리 점이 없는 칸은 0건이다** — 이벤트는 들어올 때 기록되므로 "못 본 칸"이 없다.
 */
export interface ThreatEventAxis {
  status: AxisStatus;
  points: ThreatEventPoint[];
  reason_code: string | null;
}

export interface MetricsTimeseriesResponse {
  generated_at: IsoDateTime;
  cpu: CpuAxis;
  network: NetworkAxis;
  sg_exposure: SgExposureAxis;
  asset_status: AssetStatusAxis;
  asset_inventory: AssetInventoryAxis;
  threat_events: ThreatEventAxis;
}

/* ───────────────────────────── tenants.py ───────────────────────────── */
/* /api/v1/tenants — 고객 계정 연결 · 원격 회수(Post-MVP T-4) 관리자 API. 구현은 T-17 ADR `Accepted` 뒤에 붙는다.
   경로: GET·POST /tenants · GET·PATCH·DELETE /tenants/{id} · GET /tenants/{id}/onboarding · POST /tenants/{id}/verify·suspend·resume.
   고객 계정에 들어가는 경로는 verify · resume 둘뿐이고, 정지 중에는 resume 하나다. */

/** 수집 · AI 분석 · 실행의 관문. SUSPENDED = 원격 회수(플랫폼이 그 계정에 더 들어가지 않는다). */
// UNPAID(미납)는 2026-11-02 PM 결정으로 FE에 먼저 넣은 값이다. 서버 계약은 아직 없다(#572 6번).
// 미납이면 기능을 멈추고 고객사 계정 로그인도 막는다. 90일 안에 내면 그대로 복구, 지나면 삭제한다.
export const TENANT_STATUSES = ['PENDING_CONNECTION', 'ACTIVE', 'SUSPENDED', 'UNPAID'] as const;
export type TenantStatus = (typeof TENANT_STATUSES)[number];

/** DELETE /tenants/{id} 를 받는 상태 — 연결된 적 없는 테넌트만(계정 ID 오입력을 지우고 다시 만든다). 밖이면 TENANT_STATE_CONFLICT. */
export const TENANT_DELETABLE_STATUSES: readonly TenantStatus[] = ['PENDING_CONNECTION'];
/** POST /tenants/{id}/verify 를 받는 상태 — 정지 중에는 고객 계정에 들어가지 않는다(재개는 resume). 밖이면 TENANT_STATE_CONFLICT. */
export const TENANT_VERIFIABLE_STATUSES: readonly TenantStatus[] = ['PENDING_CONNECTION', 'ACTIVE'];
/** POST /tenants/{id}/suspend 를 받는 상태 — 관제 중일 때만(연결 전은 회수할 것이 없다). 밖이면 TENANT_STATE_CONFLICT. */
export const TENANT_SUSPENDABLE_STATUSES: readonly TenantStatus[] = ['ACTIVE'];
/** POST /tenants/{id}/resume 을 받는 상태 — 정지일 때만(연결 전을 올리는 길은 verify). 밖이면 TENANT_STATE_CONFLICT. */
export const TENANT_RESUMABLE_STATUSES: readonly TenantStatus[] = ['SUSPENDED'];

/** 연결 확인 1회의 결과 — AssumeRole → GetCallerIdentity → 계정 대조 → 최소 읽기 → 관제 리전마다 GuardDuty 켜기 순으로 처음 실패한 자리. */
export const TENANT_VERIFICATION_RESULTS = [
  'OK',
  'ASSUME_DENIED', // 계정 ID 오입력도 여기로 나온다 — 연결 전이면 지우고 새로 만든다
  'ACCOUNT_MISMATCH', // 정상 경로에서는 나오지 않는 방어 확인(역할 ARN 의 계정 = 테넌트 계정이 계약)
  'READ_DENIED',
  'GUARDDUTY_DISABLED', // 관제 리전 중 하나라도 GuardDuty 를 켜지 못함(정지된 탐지기 · 조직 관리 · SCP · 권한) — 고객이 켠 뒤 다시 확인
  'UNREACHABLE',
] as const;
export type TenantVerificationResult = (typeof TENANT_VERIFICATION_RESULTS)[number];

/** GuardDuty 를 켜지 못한 관제 리전 하나와 그 사유(T-14 · #588 D). */
export interface GuardDutyRegionFailure {
  region: string;
  /** `DetectorDisabled`(정지된 탐지기 — 플랫폼이 다시 켜지 않는다) 또는 AWS 오류 코드 · 예외 클래스명. */
  reason_code: string;
}

/** 마지막 연결 확인 — 그 시각의 관측값이다. 「지금 연결된다」로 읽지 않는다. */
export interface TenantVerification {
  result: TenantVerificationResult;
  verified_at: IsoDateTime;
  /** 실패일 때만 있다(AWS 오류 코드 · 예외 클래스명). */
  reason_code: string | null;
  /**
   * GUARDDUTY_DISABLED 일 때 켜지 못한 관제 리전 전부와 리전별 사유(관제 리전 순서). 여기 없는 관제 리전은 그
   * 확인에서 켜져 있었다. `reason_code` 는 첫 항목의 사유와 같다. 그 밖의 결과와, 이 칸이 생기기 전에 남은
   * GUARDDUTY_DISABLED 기록은 null 이다.
   */
  guardduty_failures: GuardDutyRegionFailure[] | null;
}

/**
 * 지금 적용 중인 구독(T-16 · #528) — 투영이다. 결제 · 청구는 없다.
 * 원천(`subscription_source`)은 수동 등록(MANUAL) · 모의 Marketplace 계약의 현재 권리(MOCK_MARKETPLACE) ·
 * 앱 정책 Free(APP_FREE) · 실제 AWS Marketplace 권리(AWS_MARKETPLACE, 상품 등록 뒤에만 생긴다)다. 모의 계약 자체는 `/me/subscription`의 `agreement`가 권위다.
 */
export interface TenantSubscription {
  /** 요금제 이름. 'Free' · 'Business' · 'Enterprise' 밖의 옛 수동 등록 값도 보존된다. null = 등록 안 됨(Free 아님). */
  plan: string | null;
  /** YYYY-MM-DD (KST) */
  period_start: string | null;
  /** YYYY-MM-DD (KST) — 마지막 이용일(포함). */
  period_end: string | null;
  /** 모의 계약 투영이면 「자동 갱신 끔 — 기간 끝에 앱 정책 Free」. 수동 등록(MANUAL)에서는 기록일 뿐 자동 전환이 없다. */
  cancel_at_period_end: boolean;
  /** 모의 계약 투영이면 계약 기념일(1–31). 수동 등록에서는 기록일 뿐 자동 갱신이 없다. */
  billing_anchor_day: number | null;
  /** 요금(통화의 최소 단위). null = 미정 — 0으로 그리지 않는다. */
  amount_minor: number | null;
  /** ISO 4217 통화 코드. */
  currency: string | null;
}

/** 고객사 PATCH 의 구독 입력 — #528 에서 늘어난 칸은 서버 기본값(false · null)이 있어 생략할 수 있다. */
export type TenantSubscriptionInput = Pick<TenantSubscription, 'plan' | 'period_start' | 'period_end'> &
  Partial<Pick<TenantSubscription, 'cancel_at_period_end' | 'billing_anchor_day' | 'amount_minor' | 'currency'>>;

export interface TenantListItem {
  tenant_id: string;
  name: string;
  status: TenantStatus;
  aws_account_id: string;
  last_verification: TenantVerification | null;
  asset_count: number;
  open_incident_count: number;
  /** null = 구독 정보가 등록되지 않았다(Free 가 아니다). 서비스 정지와 무관하게 계약을 따른다. */
  subscription: TenantSubscription | null;
  /** 구독 투영의 원천. null = 등록 안 됨(`subscription` 도 null). */
  subscription_source: SubscriptionSource | null;
  /** 모의 계약 투영의 권리 끝 시각(UTC · 이 시각은 포함하지 않는다). MOCK_MARKETPLACE 일 때만 있다. */
  entitlement_ends_at: IsoDateTime | null;
  /** 고객사가 속한 그룹(#572 2번). null = 어느 그룹에도 없음(담당자 없음). */
  group_id: string | null;
}

export interface TenantsResponse {
  tenants: TenantListItem[];
}

export interface TenantDetail extends TenantListItem {
  access_role_arn: string;
  regions: string[];
  /** 빈 목록 = 계정 안 VPC 전체. */
  collect_vpc_ids: string[];
  /** T-6 — false 면 자동 발동(선차단 · 1분 자동 격리)만 하지 않는다. */
  auto_action_enabled: boolean;
  /** PENDING_CONNECTION 일 때만 있다 — CloudFormation 빠른 생성 링크. */
  onboarding_url: string | null;
  /** SUSPENDED 일 때만 있다. */
  suspended_at: IsoDateTime | null;
  suspended_reason: string | null;
  created_at: IsoDateTime;
  updated_at: IsoDateTime;
}

export interface TenantCreateRequest {
  name: string;
  aws_account_id: string;
  /** 생략하면 arn:aws:iam::<계정>:role/vigilantis-access */
  access_role_arn?: string;
  regions: string[];
  collect_vpc_ids?: string[];
  /**
   * 생성 시 넣을 그룹. 중앙 관리계정은 생략 가능(미배정), 관리자 직원계정은 자기 담당 그룹 중 하나를 반드시 지정한다
   * (없으면 422, 담당 밖 그룹은 403). `POST /tenants`는 관리자 직원계정(TENANT_MANAGER)에게도 열려 있다.
   */
  group_id?: string | null;
}

/** `PUT /tenants/{id}/group`(중앙 관리계정만) → 200 `TenantDetail`. null = 그룹에서 빼기. 없는 그룹은 404 `GROUP_NOT_FOUND`. */
export interface TenantGroupRequest {
  group_id: string | null;
}

/**
 * `GET /tenants/search?q=`(플랫폼 계정만, 고객사 계정 403)의 한 건. 이름 부분 일치(대소문자 무시), 최대 20건, 이름순.
 * 관리자 직원계정에게 담당 밖 고객사는 `accessible=false`로 나오고 이 세 칸 외 값이 없다.
 * 담당 밖 상세·하위 경로는 403 `AUTH_FORBIDDEN`, 없는 ID는 404다(#572 7번).
 */
export interface TenantSearchItem {
  tenant_id: string;
  name: string;
  accessible: boolean;
}

export interface TenantSearchResponse {
  items: TenantSearchItem[];
}

/** external_id 는 상세에 없고 여기 · 연결 전 onboarding_url · 재발급(TenantOnboardingResponse)에서만 나간다. */
export interface TenantCreateResponse {
  tenant: TenantDetail;
  external_id: string;
}

/** GET /tenants/{id}/onboarding — 모든 상태. 역할을 지운 고객이 같은 external_id 로 다시 만들 때 쓴다. */
export interface TenantOnboardingResponse {
  onboarding_url: string;
  external_id: string;
}

export interface TenantVerifyResponse {
  tenant: TenantDetail;
  verification: TenantVerification;
}

export interface TenantSuspendRequest {
  reason: string;
}

/** 보낸 칸만 바꾼다. aws_account_id · access_role_arn 은 바꾸지 않는다. */
export interface TenantUpdateRequest {
  name?: string;
  regions?: string[];
  collect_vpc_ids?: string[];
  auto_action_enabled?: boolean;
  subscription?: TenantSubscriptionInput | null;
}

/* ───────────────────── /me/subscription (T-16 · #528) ───────────────────── */
/* 고객사 계정의 자기 구독(packages/schemas/api/subscriptions.py). 대상 고객사는 세션이 정한다 — 요청에 tenant_id 를 싣지 않는다.
   경로: GET /me/subscription · POST /me/subscription/purchase(202) · /cancel · /stop. 응답은 전부 CustomerSubscriptionResponse.
   조회는 고객사 중앙계정 · 고객사 직원계정 모두, 쓰기는 고객사 중앙계정만. 플랫폼 계정은 역할과 관계없이 403 이다. 결제 · 청구는 없다 —
   유료 권리의 원천은 서버 안의 모의 Marketplace 계약이고 실제 AWS 호출 · 구매 · 청구가 없다. */

/** 구독 투영의 원천. */
export const SUBSCRIPTION_SOURCES = ['MANUAL', 'MOCK_MARKETPLACE', 'APP_FREE', 'AWS_MARKETPLACE'] as const;
export type SubscriptionSource = (typeof SUBSCRIPTION_SOURCES)[number];

/** 모의 Marketplace 로 구매를 요청할 수 있는 요금제(월 단위 계약형). 요금제 사이 전환은 없다. */
export const SUBSCRIPTION_PURCHASE_PLANS = ['Business', 'Enterprise'] as const;
export type SubscriptionPurchasePlan = (typeof SUBSCRIPTION_PURCHASE_PLANS)[number];

/** PENDING = 활성화 전(권리 없음) · ACTIVE = 현재 기간 끝 시각까지 권리 · FAILED · EXPIRED = 끝난 계약. */
export const MOCK_AGREEMENT_STATUSES = ['PENDING', 'ACTIVE', 'FAILED', 'EXPIRED'] as const;
export type MockAgreementStatus = (typeof MOCK_AGREEMENT_STATUSES)[number];

/** 이 사용자가 지금 요청할 수 있는 쓰기(서버 판정 · 화면 편의). 실제 차단은 쓰기 경로가 한다. */
export const SUBSCRIPTION_ACTIONS = ['PURCHASE', 'CANCEL_RENEWAL', 'STOP'] as const;
export type SubscriptionAction = (typeof SUBSCRIPTION_ACTIONS)[number];

export interface SubscriptionPurchaseRequest {
  plan: SubscriptionPurchasePlan;
}

/** POST /me/subscription/stop 의 본문 — 고객사 관리 화면의 정지와 같은 사유 칸이다(필수 · 1–500자). */
export type ServiceStopRequest = TenantSuspendRequest;

/** 모의 Marketplace 계약 1건 — 서버의 모의 공급자가 가진 현재 상태(권위 있는 원천). 실제 AWS 계약 · ARN 이 아니다. */
export interface MockAgreement {
  agreement_id: string;
  source: 'MOCK_MARKETPLACE';
  plan: string;
  status: MockAgreementStatus;
  /** false = 자동 갱신 끔. 기간 끝 시각까지 권리는 그대로다. */
  auto_renew: boolean;
  requested_at: IsoDateTime;
  activated_at: IsoDateTime | null;
  /** 현재(또는 마지막) 기간. 끝 시각은 포함하지 않는다. ACTIVE · EXPIRED 에만 있다. */
  term_start: IsoDateTime | null;
  term_end: IsoDateTime | null;
  renewal_disabled_at: IsoDateTime | null;
  /** FAILED = 실패 시각, EXPIRED = 마지막 기간의 끝 시각. */
  ended_at: IsoDateTime | null;
  /** FAILED 에만 있다(예: MOCK_ACTIVATION_FAILED). 실제 결제 실패가 아니다. */
  failure_code: string | null;
}

export interface CustomerSubscriptionResponse {
  tenant_name: string;
  /** 서비스 상태 — 계약과 따로다. SUSPENDED 여도 계약의 갱신 · 만료와 투영은 계속된다. */
  service_status: TenantStatus;
  /** 지금 적용 중인 구독(투영). null = 등록 안 됨(Free 아님). */
  subscription: TenantSubscription | null;
  /** 투영의 원천. null = 등록 안 됨. */
  source: SubscriptionSource | null;
  /** 모의 계약 투영의 권리 끝 시각(미포함). source 가 MOCK_MARKETPLACE 일 때만 있다. */
  entitlement_ends_at: IsoDateTime | null;
  /** 가장 최근 모의 계약(진행 중이면 그 계약). PENDING · FAILED 는 여기서만 보인다. */
  agreement: MockAgreement | null;
  /** 다음 자동 갱신일(YYYY-MM-DD · KST · 권리 끝 시각의 날짜). 자동 갱신 중인 모의 계약 투영에만 있다. 예정이다. */
  next_renewal_date: string | null;
  /** 만료일(YYYY-MM-DD · KST · 권리 끝 시각의 날짜) — 그 시각 뒤 앱 정책 Free. 자동 갱신을 끈 투영에만 있다. 예정이다. */
  expiry_date: string | null;
  /** 새 모의 구매 요청을 받는지(서버 설정). 실제 청구는 어느 쪽이든 없다. */
  mock_marketplace_enabled: boolean;
  /** 이 계정이 고객사 중앙계정인지(쓰기 인가). */
  can_manage: boolean;
  available_actions: SubscriptionAction[];
}

/* ─────────────────────────────── auth.py ─────────────────────────────── */
/* /api/v1/auth — 로그인 · 로그아웃 · 현재 사용자(Post-MVP T-1, #492 PR 1). 세션 · 로그인 진행은
   서버가 HttpOnly 쿠키로만 다룬다 — 브라우저 코드는 토큰을 보지 않고 `next_step`만 받는다. */

/** 로그인의 다음 단계. COMPLETED = 세션 쿠키가 발급됐다. */
export type LoginStep =
  | 'NEW_PASSWORD_REQUIRED'
  | 'TOTP_SETUP_REQUIRED'
  | 'TOTP_REQUIRED'
  | 'EMAIL_VERIFICATION_REQUIRED'
  | 'COMPLETED';

/**
 * 고객사 계정의 역할(auth.py `UserRole`, #572 5번). ADMIN = 고객사 중앙계정(모든 기능 + 직원 관리),
 * OPERATOR = 고객사 직원계정(중앙계정이 골라 준 `FeaturePermission`만), VIEWER = 대시보드 조회만
 * (문의 등록 · 조치 실행 · 인시던트 종료는 서버가 403 `AUTH_FORBIDDEN`).
 */
export type UserRole = 'ADMIN' | 'OPERATOR' | 'VIEWER';

/**
 * 기능별 권한(auth.py `FeaturePermission`, #572 5번). 고객사 중앙계정이 OPERATOR에게 준다.
 * VIEW = 자산 · 보안(인시던트) 화면 · 감사 기록 · 문의 조회 메뉴를 그린다(조회 API는 서버가 막지 않는다 —
 * 대시보드가 같은 API를 쓴다), EXECUTE_ACTION = 조치 실행, RESOLVE_INCIDENT = 인시던트 종료,
 * CREATE_INQUIRY = 문의 등록. EXECUTE_ACTION · RESOLVE_INCIDENT는 VIEW와 함께만 줄 수 있다(없으면 422).
 */
export type FeaturePermission = 'VIEW' | 'EXECUTE_ACTION' | 'RESOLVE_INCIDENT' | 'CREATE_INQUIRY';

/** 새 비밀번호 최소 길이 — User Pool 정책과 같은 값(auth.py `NEW_PASSWORD_MIN_LENGTH`). */
export const NEW_PASSWORD_MIN_LENGTH = 12;
/** 비밀번호 최대 길이 — Cognito 상한(auth.py `PASSWORD_MAX_LENGTH`). */
export const PASSWORD_MAX_LENGTH = 256;

export interface LoginStepResponse {
  next_step: LoginStep;
}

/** TOTP 등록 비밀키 — **비밀값이다.** 메모리에만 두고 저장 · 로그하지 않는다. */
export interface TotpSetupResponse {
  secret: string;
  otpauth_uri: string;
}

export interface SessionInfo {
  absolute_expires_at: IsoDateTime;
  idle_expires_at: IsoDateTime;
}

/**
 * 권한 범위(auth.py `AccountScope`, #492). PLATFORM = 플랫폼 운영자(소속 없음), TENANT = 고객사 사용자(소속 필수).
 * 소속 없는 내부 상태(UNASSIGNED)는 성공 응답에 오지 않는다 — 로그인 완료 단계는 403 `ACCOUNT_NOT_PROVISIONED`,
 * 이미 발급된 세션의 `/me`는 401 `AUTH_REQUIRED`다.
 * 플랫폼 여부는 `account_type`으로만 가른다. 역할(ADMIN)이나 `tenant_id`가 NULL인 것으로 추론하지 않는다.
 */
export type AccountType = 'PLATFORM' | 'TENANT';

/**
 * 플랫폼 계정의 권한 단계(auth.py `PlatformRole`, #492 PR 5). 플랫폼 권한은 이 값과 담당 배정에서만 나온다.
 * CENTRAL_ADMIN = 중앙 관리자(전체 고객 · 고객 생성 · 직원 관리 · 담당 배정),
 * TENANT_MANAGER = 고객 담당자(배정된 고객만 조회 · 조치 — 배정이 없으면 고객 데이터 없음. 고객사 사용자 관리
 * `/api/v1/users`는 #572 9번부터 403).
 */
export type PlatformRole = 'CENTRAL_ADMIN' | 'TENANT_MANAGER';

/**
 * 소속 쌍의 불변식(PLATFORM ↔ tenant_id null · platform_role 있음, TENANT ↔ tenant_id 있음 · platform_role null)을
 * 타입으로 둔다.
 */
export type AccountScope =
  | { account_type: 'PLATFORM'; tenant_id: null; platform_role: PlatformRole }
  | { account_type: 'TENANT'; tenant_id: string; platform_role: null };

export type CurrentUserResponse = AccountScope & {
  user_id: string;
  email: string;
  /**
   * TENANT는 ADMIN · OPERATOR · VIEWER. PLATFORM은 호환 값 ADMIN이며 플랫폼 관리 권한을 뜻하지 않는다 —
   * 플랫폼 계정의 권한은 `platform_role`로 판정한다.
   */
  role: UserRole;
  /**
   * 담당 그룹에 속한 고객사 ID(#572 2번) — TENANT_MANAGER만 실제 목록이고, CENTRAL_ADMIN · TENANT 계정은 언제나 빈 목록이다.
   * 빈 목록은 "전체"가 아니다: 중앙 관리자의 전체 범위는 `platform_role`로만 판정한다. 화면 편의용 스냅샷이라
   * 낡을 수 있다 — 실제 범위는 서버가 요청마다 다시 판정한다(403 · 404).
   */
  assigned_tenant_ids: string[];
  /**
   * 이 계정이 지금 쓸 수 있는 기능별 권한(#572 5번, 열거 선언 순서). TENANT ADMIN은 네 가지 전부, OPERATOR는
   * 고객사 중앙계정이 준 것, VIEWER는 빈 목록이다. PLATFORM(CENTRAL_ADMIN · TENANT_MANAGER)은
   * VIEW · EXECUTE_ACTION · RESOLVE_INCIDENT(문의 등록은 고객사 계정만). 메뉴 · 버튼을 그릴지는 이 값으로 정하고,
   * 서버는 같은 요청을 요청마다 다시 판정해 권한이 없으면 403 `AUTH_FORBIDDEN`이다.
   */
  permissions: FeaturePermission[];
  session: SessionInfo;
};

/* ────────────────────────────── users.py ────────────────────────────── */
/* /api/v1/users — 고객사 사용자 관리(#492 · #572 9번). 중앙 관리계정(CENTRAL_ADMIN)은 모든 고객사 사용자를,
   고객사 중앙계정(TENANT ADMIN)은 자기 고객사 사용자만 관리한다. 관리자 직원계정(TENANT_MANAGER)을 포함한 그 밖은
   서버가 403 `AUTH_FORBIDDEN`, 관리 범위 밖 대상은 404 `USER_NOT_FOUND`다.
   비밀번호 재설정(/api/v1/auth/password-reset · /confirm)은 응답 본문이 없는 204라 타입이 없다. */

export type UserStatus = 'ACTIVE' | 'DISABLED';

/** 목록은 고객사 사용자만 싣는다(플랫폼 계정 제외) — 실제로는 TENANT 쪽만 온다. */
export type UserListItem = AccountScope & {
  user_id: string;
  email: string;
  role: UserRole;
  status: UserStatus;
  /** 로그인한 적이 없으면 null. */
  last_login_at: IsoDateTime | null;
  /** 기능별 권한(#572 5번) — ADMIN은 네 가지 전부, OPERATOR는 부여받은 것, VIEWER는 빈 목록. */
  permissions: FeaturePermission[];
};

/**
 * `PUT /api/v1/users/{user_id}/permissions` — OPERATOR의 기능별 권한을 통째로 바꾼다(#572 5번). 빈 목록은 전부 회수.
 * EXECUTE_ACTION · RESOLVE_INCIDENT를 넣으려면 VIEW도 넣는다(없으면 422). 대상이 OPERATOR가 아니면 409
 * `USER_STATE_CONFLICT`, 지금과 같은 목록이면 409. 성공은 204이고 이력 `PERMISSIONS_CHANGED`가 남는다.
 */
export interface UserPermissionsRequest {
  permissions: FeaturePermission[];
}

export interface UsersResponse {
  items: UserListItem[];
}

export interface UserInviteRequest {
  email: string;
  role: UserRole;
  /**
   * 초대할 고객(UUID). 스키마상 선택이지만 **중앙 관리계정은 반드시 보낸다**(빠지면 서버가 거절).
   * 고객사 ADMIN은 생략한다(서버가 자기 소속으로 한정한다). 계정 종류(account_type)는 입력이 아니다.
   */
  tenant_id?: string | null;
  /**
   * 같은 이메일의 기존 Cognito 계정을 이 앱 사용자로 연결한다. 중앙 관리계정(CENTRAL_ADMIN)의 명시적 선택일 때만
   * true다 — 그 밖의 true는 서버가 403 `AUTH_FORBIDDEN`으로 거절한다(고객사 ADMIN은 언제나 false).
   */
  recover_existing: boolean;
  /**
   * OPERATOR 초대에만 쓴다(#572 5번). 생략 · 빈 목록 = 권한 없이 초대(기본 선택 없음 — 화면이 "업무 권한 없이
   * 초대"를 명시적으로 확인한다). 다른 역할에 주면 422.
   */
  permissions?: FeaturePermission[];
}

export type UserEventAction =
  | 'USER_INVITED'
  | 'INVITE_RESENT'
  | 'ROLE_CHANGED'
  | 'STATUS_CHANGED'
  | 'SESSIONS_REVOKED'
  /** 플랫폼 직원 권한(`platform_role`) 변경 — 직원 관리 API(#492 PR 5)가 남긴다. */
  | 'PLATFORM_ROLE_CHANGED'
  /** 고객 담당자의 담당 고객 직접 배정 변경 — 과거 이력 값이다(#492 PR 5). */
  | 'TENANT_ASSIGNMENTS_CHANGED'
  /** OPERATOR 기능별 권한 교체 — `PUT /users/{user_id}/permissions`(#572 5번)가 남긴다. */
  | 'PERMISSIONS_CHANGED'
  /** 관리자 직원계정의 담당 그룹 배정 변경 — `PUT /staff/{user_id}/groups`와 등급 변경이 남긴다(#572 2번). */
  | 'GROUP_ASSIGNMENTS_CHANGED';

/** 이력에 실리는 값의 닫힌 목록 — 없는 항목은 null(또는 생략)이다. */
export interface UserEventState {
  role?: UserRole | null;
  platform_role?: PlatformRole | null;
  status?: UserStatus | null;
  revoked_session_count?: number | null;
  recover_existing?: boolean | null;
  tenant_id?: string | null;
  /** 담당 고객 배정(TENANT_ASSIGNMENTS_CHANGED)의 전후 고객 ID 목록. */
  tenant_ids?: string[] | null;
  /** OPERATOR 기능별 권한의 전후(PERMISSIONS_CHANGED · USER_INVITED · ROLE_CHANGED). 빈 목록 = 권한 없음. */
  permissions?: FeaturePermission[] | null;
  /** 담당 그룹 배정(GROUP_ASSIGNMENTS_CHANGED)의 전후 그룹 ID 목록. */
  group_ids?: string[] | null;
}

export interface UserEventItem {
  event_id: string;
  actor_user_id: string;
  target_user_id: string;
  action: UserEventAction;
  before_state: UserEventState;
  after_state: UserEventState;
  occurred_at: IsoDateTime;
}

export interface UserEventsResponse {
  items: UserEventItem[];
}

/* /api/v1/staff — 플랫폼(관리자) 직원 관리(#492 PR 5 · #572 1번, schemas/api/staff.py). 직원 관리 전 경로는 중앙 관리계정만 쓴다(관리자 직원계정 403, #572 4번).
   목록에는 중앙 관리계정 자신을 포함한 플랫폼 계정 전부가 온다.
   직원 초대는 `POST /staff`(StaffInviteRequest → 201 StaffItem), 재발송은 `POST /staff/{id}/invite/resend`(204)다(#572 1번). */

/** 직원 이메일 초대(#572 1번). 만드는 계정은 담당 고객사 없는 `TENANT_MANAGER`로 고정 — 등급·배정 칸이 없다.
 *  Cognito에 이미 있는 이메일은 409 `USER_STATE_CONFLICT`(자동 연결 없음). */
export interface StaffInviteRequest {
  email: string;
}

/** 직원 등급 변경(`PUT /staff/{id}/role` → 204). 자기 자신은 403, 지금과 같은 등급 · 마지막 활성 중앙 관리계정의
 *  강등은 409 `USER_STATE_CONFLICT`다. 등급이 바뀌면 저장된 담당 그룹이 비워진다. */
export interface StaffRoleRequest {
  platform_role: PlatformRole;
}

export interface StaffItem {
  user_id: string;
  email: string;
  platform_role: PlatformRole;
  status: UserStatus;
  /** 로그인한 적이 없으면 null. */
  last_login_at: IsoDateTime | null;
}

export interface StaffResponse {
  items: StaffItem[];
}

/** 관리자 직원계정의 담당 그룹 교체(`PUT /staff/{id}/groups`). 전체 교체이며 빈 목록은 배정 전부 해제다.
 *  중복 ID 422, 없는 그룹 404 `GROUP_NOT_FOUND`, 같은 집합 409, 대상이 TENANT_MANAGER가 아니면 409. */
export interface StaffGroupsRequest {
  group_ids: string[];
}

/** 관리자 직원계정의 담당 그룹(`GET`·`PUT /staff/{id}/groups`). */
export interface StaffGroupsResponse {
  group_ids: string[];
}

/* ────────────────────────────── groups.py ────────────────────────────── */
/* /api/v1/groups — 고객사 그룹(#572 2번, schemas/api/groups.py).
   `GET /groups`(중앙 관리계정은 전체, 관리자 직원계정은 자기 담당 그룹만, 고객사 계정 403),
   `POST /groups`(중앙 관리계정만 → 201),
   `DELETE /groups/{id}`(중앙 관리계정만 → 204; 그룹의 고객사는 미배정이 되고 직원 배정은 함께 지워진다). */

export interface GroupItem {
  group_id: string;
  name: string;
  /** 그룹에 속한 고객사 수. */
  tenant_count: number;
  created_at: IsoDateTime;
  updated_at: IsoDateTime;
}

export interface GroupsResponse {
  items: GroupItem[];
}

/** 1–100자. 같은 이름은 409 `GROUP_NAME_CONFLICT`. */
export interface GroupCreateRequest {
  name: string;
}

/* ───────────────────── signup_requests.py · inquiries.py ───────────────────── */

/** 서버 기본값은 page=1 · page_size=20. page는 1 이상, page_size는 1–100이다. */
export interface PaginationParams {
  page?: number;
  page_size?: number;
}

interface PaginationMetadata {
  page: number;
  page_size: number;
  total: number;
  /** 전체 결과가 비어 있으면 0. */
  total_pages: number;
}

export type SignupRequestStatus = 'NEW' | 'IN_REVIEW' | 'APPROVED' | 'REJECTED';

/** 판정 당시의 서버 스냅샷이다. 현재 사용자 정보로 대체하지 않는다. */
export interface SignupRequestDecisionItem {
  actor_user_id: string;
  actor_email: string;
  decided_at: IsoDateTime;
  outcome: 'APPROVED' | 'REJECTED';
  rejected_reason: string | null;
}

export interface SignupRequestItem {
  request_id: string;
  tenant_id: string | null;
  company_name: string;
  contact_name: string;
  email: string;
  phone: string | null;
  note: string | null;
  status: SignupRequestStatus;
  rejected_reason: string | null;
  created_at: IsoDateTime;
  updated_at: IsoDateTime;
  decision: SignupRequestDecisionItem | null;
}

export interface SignupRequestsResponse extends PaginationMetadata {
  items: SignupRequestItem[];
}

export interface SignupRequestApproveRequest {
  aws_account_id: string;
  regions: string[];
}

export interface SignupRequestApproveResponse {
  request: SignupRequestItem;
  tenant: TenantCreateResponse;
}

/**
 * `POST /signup-requests`: 로그인 없이 받는다(packages/schemas/api/signup_requests.py). 재시도 키는
 * `Idempotency-Key` 헤더로 싣는다(lib/api/client.ts `submitSignupRequest`).
 */
export interface SignupRequestCreate {
  company_name: string;
  contact_name: string;
  /** 승인되면 이 이메일로 회사 관리자 계정을 초대한다. */
  email: string;
  phone: string | null;
  /** 관제할 AWS 환경(자유 입력). */
  note: string | null;
}

/** `POST /signup-requests` 202 응답. 처음 접수와 같은 키의 재시도 응답이 같다. */
export interface SignupRequestAccepted {
  request_id: string;
}

export type InquiryStatus = 'OPEN' | 'IN_PROGRESS' | 'RESOLVED';
export type InquiryCategory = 'OUTAGE' | 'BUG' | 'OTHER';

export interface InquiryItem {
  inquiry_id: string;
  tenant_id: string;
  tenant_name: string;
  author_email: string;
  author_role: UserRole;
  category: InquiryCategory;
  title: string;
  body: string;
  occurred_at: IsoDateTime | null;
  page_path: string | null;
  status: InquiryStatus;
  created_at: IsoDateTime;
  updated_at: IsoDateTime;
}

export interface InquiriesResponse extends PaginationMetadata {
  items: InquiryItem[];
}

/* ────────────────────────────── audit.py ────────────────────────────── */
/* GET /api/v1/audit-events — 조치 승인 · 종료 판단의 감사 기록(Post-MVP T-2 · #544). 모든 역할이 본다.
   질의: incident_id · since · until(occurred_at ∈ [since, until)) · cursor · limit(기본 50 · 1–100).
   최신순이고 next_cursor 가 null 이면 마지막 쪽이다. 고객사 계정은 자기 테넌트의 기록만 받는다. */

export const AUDIT_EVENTS_DEFAULT_LIMIT = 50;
export const AUDIT_EVENTS_MAX_LIMIT = 100;

/** 실행을 시작한 사유(packages/schemas/runbooks.py `TriggerSource`). USER_APPROVAL 만 사람이 시작한다. */
export type TriggerSource =
  | 'USER_APPROVAL' // 관제자 승인 실행
  | 'PRE_MITIGATION_0_5S' // High 위협 즉시 선차단
  | 'TIMEOUT_ISOLATION_1M' // 1분 미응답 만료 자동 격리
  | 'AUTO_ON_FAILURE' // 주 조치 실패 시 자동 복구
  | 'NACL_DENY_EXPIRED_24H'; // 차단 24시간 고정 만료 자동 해제 (T-11 · #597)

export type AuditEventAction = 'ACTION_EXECUTION_STARTED' | 'INCIDENT_RESOLVED';

/**
 * 누가 · 무엇이 시작했나. 이메일을 보일지는 보는 사람이 정한다.
 * PLATFORM_USER 의 이메일은 플랫폼 계정이 볼 때만 오고, 고객사 계정에는 null 이다(「플랫폼 운영자」로 표시).
 */
export type AuditActor =
  | { kind: 'TENANT_USER'; email: string }
  | { kind: 'PLATFORM_USER'; email: string | null }
  | { kind: 'SYSTEM'; email: null };

interface AuditEventBase {
  event_id: string;
  occurred_at: IsoDateTime;
  actor: AuditActor;
  incident_id: string;
  /** 테넌트가 없는 기존 인시던트는 null. */
  tenant_id: string | null;
}

/** 실행이 새로 예약됐다 — 사람 승인 · 자동 발동 · 수동 복구 3종. 같은 Key 재요청은 기록되지 않는다. */
export interface ExecutionStartedEvent extends AuditEventBase {
  action: 'ACTION_EXECUTION_STARTED';
  trigger_source: TriggerSource;
  execution_id: string;
  runbook_id: RunbookId;
  target_arn: string;
}

/** 종료 판단이 새로 저장됐다. 종료 사유(resolution_note)는 인시던트 상세에만 있다. */
export interface IncidentResolvedEvent extends AuditEventBase {
  action: 'INCIDENT_RESOLVED';
  resolution: ResolutionJudgement;
}

export type AuditEventItem = ExecutionStartedEvent | IncidentResolvedEvent;

export interface AuditEventsResponse {
  items: AuditEventItem[];
  /** 다음 쪽 질의에 그대로 돌려준다(해석하지 않는다). null 이면 마지막 쪽. */
  next_cursor: string | null;
}

/* ────────────────────────── api/platform_events.py ────────────────────────── */
/* GET /api/v1/platform-events — 플랫폼 활동 로그(#589 C). 플랫폼 관리 등급(CENTRAL_ADMIN · TENANT_MANAGER)만
   본다 — 고객사 계정은 403. 원천은 packages/schemas/api/platform_events.py · schemas/platform_events.py.
   질의(모두 선택): since · until(occurred_at ∈ [since, until), 시간대 필수) · category · action · outcome ·
   actor_kind · actor_user_id · tenant_id · target_type · target_id(target_type 과 함께만) · cursor ·
   limit(기본 50 · 1–100). 최신순이고 next_cursor 가 null 이면 마지막 쪽이다. 범위 밖 · 형식이 어긋난 ID 는 빈 목록이다.
   범위: 중앙 관리자는 전부, 담당자는 담당 고객사의 행 + 고객사 없는 본인 행(자기가 한 행 · 자기 계정의 로그인 시도 등).
   범위 밖 404(ACCESS_OUT_OF_SCOPE) 행은 중앙 관리자만 읽는다 — 담당자는 action 으로 골라도 빈 목록이다. */

export const PLATFORM_EVENTS_DEFAULT_LIMIT = 50;
export const PLATFORM_EVENTS_MAX_LIMIT = 100;

export type PlatformEventCategory =
  | 'AUTH'
  | 'ACCESS'
  | 'USER_ADMIN'
  | 'TENANT_ADMIN'
  | 'INCIDENT'
  | 'ACTION'
  | 'SUPPORT'
  | 'COLLECTION'
  | 'NOTIFICATION';

export type PlatformEventAction =
  | 'AUTH_LOGIN'
  | 'AUTH_MFA'
  | 'AUTH_LOGOUT'
  | 'AUTH_PASSWORD_RESET'
  | 'AUTH_TOTP_RECOVERY'
  | 'ACCESS_FORBIDDEN'
  | 'ACCESS_OUT_OF_SCOPE'
  | 'USER_INVITE'
  | 'USER_INVITE_RESEND'
  | 'USER_ROLE_CHANGE'
  | 'USER_STATUS_CHANGE'
  | 'USER_SESSIONS_REVOKE'
  | 'USER_PLATFORM_ROLE_CHANGE'
  | 'USER_GROUP_ASSIGNMENTS_CHANGE'
  | 'USER_PERMISSIONS_CHANGE'
  | 'TENANT_GROUP_CREATE'
  | 'TENANT_GROUP_DELETE'
  | 'TENANT_GROUP_ASSIGNMENT_CHANGE'
  | 'TENANT_CREATE'
  | 'TENANT_UPDATE'
  | 'TENANT_SUSPEND'
  | 'TENANT_RESUME'
  | 'TENANT_VERIFY'
  | 'TENANT_AUTO_ACTION_CHANGE'
  | 'TENANT_DELETE'
  | 'INCIDENT_CREATE'
  | 'INCIDENT_ANALYZE'
  | 'INCIDENT_RESOLVE'
  | 'INCIDENT_EVIDENCE_EXPORT'
  | 'INCIDENT_REPORT_DRAFT_GENERATE'
  | 'INCIDENT_REPORT_DRAFT_DOWNLOAD'
  | 'INCIDENT_ESCALATE'
  | 'ACTION_APPROVE'
  | 'ACTION_AUTO_TRIGGER'
  | 'ACTION_BLOCK'
  | 'ACTION_COMPLETE'
  | 'ACTION_ROLLBACK'
  | 'SIGNUP_REQUEST_CREATE'
  | 'SIGNUP_REQUEST_DECIDE'
  | 'INQUIRY_CREATE'
  | 'INQUIRY_STATUS_CHANGE'
  | 'INQUIRY_NOTE_ADD'
  | 'COLLECTION_RUN'
  | 'NOTIFICATION_SEND';

/** 거절(DENIED) · 실패(FAILED)면 details.reason_code 가 있다. */
export type PlatformEventOutcome =
  | 'SUCCEEDED'
  | 'DENIED'
  | 'FAILED';

export type PlatformActorKind =
  | 'USER'
  | 'SYSTEM'
  | 'ANONYMOUS';

export type PlatformEventTargetType =
  | 'USER'
  | 'TENANT'
  | 'INCIDENT'
  | 'EXECUTION'
  | 'SIGNUP_REQUEST'
  | 'INQUIRY'
  | 'COLLECTION_RUN'
  | 'NOTIFICATION'
  | 'TENANT_GROUP';

/**
 * 누가 · 무엇이 했나. 로그인 · MFA · 비밀번호 재설정 시도는 로그인 전이라 ANONYMOUS 이고, 시도한 계정은 target 이다.
 * email 은 지금 값이고, account_type · platform_role 은 기록 시점 값이다.
 */
export type PlatformEventActor =
  | {
      kind: 'USER';
      user_id: string;
      email: string;
      account_type: AccountType | 'UNASSIGNED';
      /** PLATFORM 계정만 있다. */
      platform_role: PlatformRole | null;
    }
  | {
      kind: 'SYSTEM' | 'ANONYMOUS';
      user_id: null;
      email: null;
      account_type: null;
      platform_role: null;
    };

export interface PlatformEventItem {
  event_id: string;
  occurred_at: IsoDateTime;
  category: PlatformEventCategory;
  action: PlatformEventAction;
  outcome: PlatformEventOutcome;
  actor: PlatformEventActor;
  /** 고객사 없는 일(플랫폼 계정 로그인 등)은 null. */
  tenant_id: string | null;
  target: { type: PlatformEventTargetType; id: string } | null;
  /** 행동별 기록 계약의 값(before · after · reason_code · changed_fields 등). 비밀번호 · 토큰 · 이메일 칸은 없다.
   *  TENANT_UPDATE 의 changed_fields 는 값이 바뀐 칸 이름(name · regions · collect_vpc_ids · subscription)이고,
   *  TENANT_AUTO_ACTION_CHANGE 의 before · after 는 ENABLED · DISABLED 다.
   *  COLLECTION_RUN 은 region 과 status(SUCCESS · PARTIAL · FAILED)를 싣는다 — 일부 조회를 못 본 회차(PARTIAL)는
   *  끝까지 돈 회차라 outcome 이 SUCCEEDED 이고, FAILED 일 때만 outcome 이 FAILED 다. 회차마다가 아니라 그
   *  고객사 · 리전의 회차 상태가 직전과 달라질 때만 한 행이 남는다(「이때부터 이 상태」로 읽는다). */
  details: Record<string, unknown>;
  session_id: string | null;
  /** 클라이언트가 X-Request-ID 로 정할 수 있다 — 같은 값이라고 같은 요청이라는 증거가 아니다. */
  request_id: string | null;
  /** 실제 접속지 설정(#589 D) 전의 행은 프록시 주소다. */
  source_ip: string | null;
  /** 받은 값 그대로다 — 마크업이 있을 수 있어 글자로만 출력한다. */
  user_agent: string | null;
}

export interface PlatformEventsResponse {
  items: PlatformEventItem[];
  /** 다음 쪽 질의에 그대로 돌려준다(해석하지 않는다). null 이면 마지막 쪽. */
  next_cursor: string | null;
}

/** GET /platform-events 의 질의(위 머리 주석의 12개). 커서로 다음 쪽을 읽을 때는 나머지 값을 첫 쪽과 같게 둔다. */
export interface PlatformEventsQuery {
  since?: IsoDateTime;
  until?: IsoDateTime;
  category?: PlatformEventCategory;
  action?: PlatformEventAction;
  outcome?: PlatformEventOutcome;
  actor_kind?: PlatformActorKind;
  actor_user_id?: string;
  tenant_id?: string;
  target_type?: PlatformEventTargetType;
  /** target_type 과 함께만 보낸다(없으면 422). */
  target_id?: string;
  cursor?: string;
  limit?: number;
}

// ─────────────────────────────────────────────────────────────────────────────
// 도입 신청 · 고객사 문의 · 관리자 알림(2026-10-29 FE 초안 → #552로 서버에 들어왔다). 원천은
// packages/schemas/api/signup_requests.py · inquiries.py · notifications.py · support.py다. 화면: 로그인 창 회원가입(도입 신청),
// 고객사 계정 사이드바 [문의하기](고객사 문의), 관리자 상단바 종 · /signup-requests · /inquiries.
// 상태 · 목록 항목 · 페이지 응답(`SignupRequestItem` · `InquiryItem` 등)은 위 signup_requests.py · inquiries.py 구역에 있다(#565).
// ─────────────────────────────────────────────────────────────────────────────

/** `POST /signup-requests`: 로그인 없이 받는다. 202 { request_id }. */
export interface SignupRequestCreate {
  company_name: string;
  contact_name: string;
  /** 승인되면 이 이메일로 회사 관리자 계정을 초대한다. */
  email: string;
  phone: string | null;
  /** 관제할 AWS 환경(자유 입력). */
  note: string | null;
}

/**
 * `PUT /signup-requests/{id}/status` 요청. REJECTED로 옮길 때는 `reason`(반려 사유)이 필수이고 비면 422,
 * 다른 상태면 null이다. 고객사 정지(`POST /tenants/{id}/suspend`의 reason, 응답 suspended_reason)와 같은 모양이다.
 * 승인은 `POST /signup-requests/{id}/approve`로만 한다. 기존 화면 호환을 위해 상태 타입은 유지하지만 APPROVED PUT은 서버가 거절한다.
 */
export interface SignupRequestStatusChange {
  status: SignupRequestStatus;
  reason: string | null;
}

/**
 * `POST /inquiries`: 문의 등록 권한(`CREATE_INQUIRY`, #572 5번)이 있는 고객사 계정만 — ADMIN과 권한을 받은 OPERATOR.
 * VIEWER · 권한 없는 OPERATOR · 플랫폼 계정은 403 `AUTH_FORBIDDEN`. 소속 고객사 · 작성자는 서버가 세션에서 채운다. 201 InquiryItem.
 */
export interface InquiryCreate {
  category: InquiryCategory;
  title: string;
  body: string;
  /** 문제가 생긴 시각(모르면 null). */
  occurred_at: IsoDateTime | null;
  /** 문의를 보낸 화면의 경로(예: `/monitoring?axis=security`). */
  page_path: string | null;
}

/** 관리자 알림 종류. 도입 신청 접수 · 고객 문의 접수. */
export type NotificationKind = 'SIGNUP_REQUEST' | 'INQUIRY';

export interface NotificationItem {
  notification_id: string;
  kind: NotificationKind;
  /** 알림이 가리키는 신청 · 문의의 ID. */
  target_id: string;
  /** 문의 알림이면 그 고객사 ID, 도입 신청 알림이면 null(아직 고객사가 없다). */
  tenant_id: string | null;
  /** 누가: 신청 회사명 · 문의 고객사명. */
  subject: string;
  /** 무엇을: 신청 담당자 이름 · 문의 제목. */
  summary: string;
  /** 문의 알림일 때만 있다. */
  inquiry_category: InquiryCategory | null;
  created_at: IsoDateTime;
  read_at: IsoDateTime | null;
}

/** `GET /notifications`: 플랫폼 계정만. 최근 50건과 읽지 않은 수. */
export interface NotificationsResponse {
  items: NotificationItem[];
  unread_count: number;
}

/** 문의 처리 기록의 종류: 접수 · 상태 변경 · 운영자 메모. */
export type InquiryEventAction = 'INQUIRY_CREATED' | 'STATUS_CHANGED' | 'NOTE_ADDED';

/**
 * 문의 처리 기록 한 줄. 고치거나 지우지 않고 쌓기만 한다(사용자 관리 이력 `user_admin_events`와 같은 방식).
 * 상태 변경이면 before · after가, 메모면 note가 있다. 상태를 바꾸면서 메모를 남기면 한 줄에 둘 다 있다.
 */
export interface InquiryEventItem {
  event_id: string;
  inquiry_id: string;
  actor_user_id: string;
  actor_email: string;
  action: InquiryEventAction;
  before_status: InquiryStatus | null;
  after_status: InquiryStatus | null;
  note: string | null;
  occurred_at: IsoDateTime;
}

/** `GET /inquiries/{id}/events`: 플랫폼 계정만. 오래된 것부터. */
export interface InquiryEventsResponse {
  items: InquiryEventItem[];
}

/* ────────────────────────────── settings.py ────────────────────────────── */

/** 키는 대소문자 무시, 값은 양끝 공백 제거·대소문자 무시 후 정확 일치한다. */
export interface ProtectedTagRule {
  key: string;
  values: string[];
}

/** 현재 이메일의 연결 상태. READY는 구독 확인·라우트 준비 상태다. */
export type EmailNotificationStatus =
  | 'UNSET'
  | 'SETUP_PENDING'
  | 'SETUP_FAILED'
  | 'CONFIRMATION_PENDING'
  | 'READY';

export interface NotificationSettings {
  slack_configured: boolean;
  /** null이면 email_status는 UNSET, 주소가 있으면 UNSET 이외의 상태다. */
  email_address: string | null;
  email_status: EmailNotificationStatus;
  /**
   * 이전 방식으로 설정된 SNS 이메일 경로가 남아 있다. 받는 주소 · 구독 확인 · 발송 결과를 뜻하지 않는다.
   * 이때도 관리 이메일은 email_address null · UNSET이며, email_address를 null로 보내면 이 경로를 해제한다.
   */
  legacy_sns_configured: boolean;
}

/** 생략은 유지, null은 채널 해제. 하나 이상의 필드를 보낸다. */
export interface NotificationSettingsUpdateRequest {
  /** 쓰기 전용. 응답·로그·오류에는 원문을 싣지 않는다. */
  slack_webhook_url?: string | null;
  /** SETUP_FAILED에서 같은 주소를 명시하면 연결을 재시도한다. 생략하면 상태를 유지한다. */
  email_address?: string | null;
}

/** GET/PATCH /api/v1/tenants/{tenant_id}/settings의 200 응답. */
export interface TenantSettings {
  tenant_id: string;
  protected_tags: ProtectedTagRule[];
  notifications: NotificationSettings;
  /** 설정을 수정한 UTC 시각. 비동기 연결 상태 확인 시각과 다르다. */
  updated_at: IsoDateTime;
}

/** 생략은 유지. protected_tags 배열은 전체 교체하며 []로 전부 해제한다. */
export interface TenantSettingsUpdateRequest {
  protected_tags?: ProtectedTagRule[];
  notifications?: NotificationSettingsUpdateRequest;
}

/** 비용을 묶는 자산 유형 칸(packages/schemas/api/costs.py `CostBucket`). 보안 그룹 · NACL · ASG · 시작 템플릿은 요금이 없어 칸이 없다. */
export type CostBucket = 'EC2' | 'EBS' | 'ALB_TARGET_GROUP' | 'OTHER';

/**
 * `GET /api/v1/costs/by-asset-type`(#572 11번): 고객사 하나의 최근 30일 자원 사용 금액(Cost Explorer, RECORD_TYPE=Usage).
 * 크레딧 · 환불 · 세금은 빼므로 청구 금액이 아니다. 고객사 계정은 자기 고객사, 플랫폼 계정은 `?tenant_id=`가 필요하다.
 * 서버가 고객사마다 하루(UTC) 한 번 받아 두고, 읽지 못해도 200 + `UNAVAILABLE`이다.
 */
export interface AssetCostsResponse {
  status: 'READY' | 'UNAVAILABLE';
  /**
   * UNAVAILABLE 사유. READY면 null. COST_EXPLORER_ACCESS_DENIED · COST_EXPLORER_NOT_ENABLED ·
   * COST_EXPLORER_DATA_UNAVAILABLE · COST_EXPLORER_THROTTLED · COST_CURRENCY_UNSUPPORTED · TENANT_<상태> · 그 밖의 AWS 오류 코드.
   */
  reason_code: string | null;
  currency: 'USD';
  /** 조회 구간. 날짜(YYYY-MM-DD, UTC)이고 끝은 포함하지 않는다(Cost Explorer 규칙). */
  period_start: string;
  period_end: string;
  /** 비용을 거른 리전 = 고객사의 관제 리전. 관제 밖 리전 · 리전 없는(global) 요금은 빠진다. */
  regions: string[];
  /** 네 칸의 합(반올림한 칸의 합). 소수 2자리 문자열. UNAVAILABLE이면 null. */
  total: string | null;
  /** 네 칸 전부(0원 포함), EC2 · EBS · ALB_TARGET_GROUP · OTHER 순서. UNAVAILABLE이면 빈 배열. */
  items: { bucket: CostBucket; amount: string }[];
  /** 구간 안에 확정되지 않은 금액(Cost Explorer `Estimated`)이 있으면 true. UNAVAILABLE이면 false. */
  estimated: boolean;
  /**
   * 서버가 Cost Explorer에서 받은 시각(UNAVAILABLE이면 실패를 정한 시각). 하루 한 번 받고 그 사이는 저장분을 준다.
   * AWS 비용 데이터 자체가 24시간까지 늦게 반영될 수 있어, 최근 하루 이틀 금액은 나중에 바뀔 수 있다.
   */
  retrieved_at: IsoDateTime;
}

// --- 위협 이벤트 목록(#572 10번) — packages/schemas/api/threat_events.py ---------------------------

/** 조회 기간(일). 하루 · 일주일 · 한 달. 그 밖의 값은 422다. */
export type ThreatRangeDays = 1 | 7 | 30;

/** 전체 개방 포트. 정규화 이벤트(packages/schemas/events.py `OpenIpThreatPayload`) 그대로다. */
export interface OpenIpPayload {
  protocol: string;
  from_port: number | null;
  to_port: number | null;
  source_cidr: string;
}

/** SSH 무차별 대입. 정규화 이벤트(`SshBruteForceThreatPayload`) 그대로다. */
export interface SshBruteForcePayload {
  source_ip: string;
  failed_attempt_count: number;
  window_seconds: number;
}

/**
 * GuardDuty 탐지(#588 C). 정규화 이벤트(`GuardDutyFindingThreatPayload`) 그대로다. 대상 자원은 항목의 `target_arn`이다 —
 * EC2 인스턴스면 인스턴스 ARN, 그 밖의 자원(`resource_type`: AccessKey · S3Bucket …)은 탐지 자체의 ARN이다.
 * 심각도 7.0 이상 HIGH · 4.0 이상 MEDIUM · 그 아래 LOW로 판정하고, LOW는 이벤트만 남는다(인시던트 없음).
 * `region`은 읽은 탐지기의 리전, `finding_region`은 탐지가 표시한 리전이다 — 글로벌 서비스(IAM · STS) 탐지는
 * 다른 리전에서 탐지해도 us-east-1로 표시돼 둘이 다를 수 있다.
 */
export interface GuardDutyFindingPayload {
  finding_id: string;
  finding_type: string;
  /** 0.0–10.0 */
  severity: number;
  resource_type: string;
  /** 읽은 탐지기의 리전 */
  region: string;
  /** 탐지의 Region */
  finding_region: string;
  first_seen_at: IsoDateTime;
  last_seen_at: IsoDateTime;
}

export type ThreatEventItem =
  | {
      threat_event_id: string;
      event_type: 'OPEN_IP';
      target_arn: string;
      occurred_at: IsoDateTime;
      payload: OpenIpPayload;
    }
  | {
      threat_event_id: string;
      event_type: 'SSH_BRUTE_FORCE';
      target_arn: string;
      occurred_at: IsoDateTime;
      payload: SshBruteForcePayload;
    }
  | {
      threat_event_id: string;
      event_type: 'GUARDDUTY_FINDING';
      target_arn: string;
      occurred_at: IsoDateTime;
      payload: GuardDutyFindingPayload;
    };

/**
 * `GET /api/v1/threat-events?days=1|7|30` — 기간 [window_start, window_end] 안 이벤트를 최근 것부터
 * (같은 시각은 `threat_event_id` 내림차순) 최대 500건, 커서는 없다. 범위는 인시던트 목록 · 메트릭과 같고(고객사 계정 = 자기 고객사),
 * 관제 리전 · 기간 조건은 메트릭 축 6과 같다.
 */
export interface ThreatEventsResponse {
  window_start: IsoDateTime;
  window_end: IsoDateTime;
  /** 기간 안 전체 건수. `items`가 상한에 걸려 잘렸으면 `items.length`보다 크다. */
  total: number;
  items: ThreatEventItem[];
}

// --- 플랫폼 상태 · 고객사별 API 호출 통계(#572 6번) — packages/schemas/api/platform.py --------------------
// GET /api/v1/platform/overview?hours=24 — 중앙 관리계정(PLATFORM · CENTRAL_ADMIN) 전용, 그 밖은 403 AUTH_FORBIDDEN.
// 값은 이미 저장된 기록을 센 것이다(새 수집 없음). 호출 통계 구역은 lib/platform-status.ts 의 FE 제안(#578) 모양을
// 따른다 — 시간 칸은 UTC 정시이고 KST 변환은 FE 가 한다.

/** 호출 통계 보관 기간(일). 오늘과 그 전 이 일수의 칸을 남긴다. */
export const API_USAGE_RETENTION_DAYS = 30;
/** `hours`의 상한(= 보관 기간을 시간으로 편 값). 오늘 치를 더 남기므로 어느 시각에 조회해도 지워진 칸이 끼지 않는다. */
export const API_USAGE_MAX_WINDOW_HOURS = API_USAGE_RETENTION_DAYS * 24;
/** `hours`를 생략했을 때의 조회 기간(시간). */
export const API_USAGE_DEFAULT_WINDOW_HOURS = 24;

/** 서버 TenantStatus 세 값. `UNPAID`는 FE 선행 값이라 서버 집계에는 없다. */
export type PlatformTenantStatus = Exclude<TenantStatus, 'UNPAID'>;

/** 연결 상태별 고객사 수. 세 상태가 0이어도 전부 실리고 합은 `total`이다. */
export interface PlatformTenantCounts {
  total: number;
  by_status: Record<PlatformTenantStatus, number>;
}

/** 최근 `window_hours`시간(24) 안에 끝난(진행 중은 시작한) 수집 회차 수. 회차는 (고객사, 리전) 단위다. */
export interface PlatformCollectionCounts {
  window_hours: number;
  success: number;
  partial: number;
  failed: number;
  in_progress: number;
}

/** 상태별 인시던트 수. 여섯 상태가 0이어도 전부 실리고 합은 `total`이다(`tenants.by_status`와 같은 모양). */
export interface PlatformIncidentCounts {
  total: number;
  by_status: Record<IncidentStatus, number>;
}

/** 고객사 하나의 시간별 호출 수와 과다 호출 판정 입력. */
export interface TenantApiUsage {
  tenant_id: string;
  tenant_name: string;
  tenant_status: PlatformTenantStatus;
  /** 수집 자산 수(`assets.tenant_id` 기준, 사라진 자산 제외) — 과다 호출 기준 계산의 입력. */
  asset_count: number;
  /** 고객사 계정 수(`app_users.tenant_id` 기준, 상태 무관) — 과다 호출 기준 계산의 입력. */
  staff_count: number;
  /** 한 시간에 이 건수를 넘으면 과다 호출. 계산식이 정해지기 전에는 null이라 판정을 그리지 않는다. 계산은 서버가 한다. */
  threshold_per_hour: number | null;
  /** `hourly`의 합. */
  total_calls: number;
  /** `ApiUsageSummary.hours`와 같은 길이 · 순서의 시간별 호출 수. 호출 없는 칸은 0. */
  hourly: number[];
}

/**
 * 고객사(TENANT) 계정이 세션을 통과해 `/api/*`를 부른 횟수 — 고객사 × UTC 1시간. 로그인 전 호출 · WebSocket ·
 * 플랫폼 계정의 호출은 세지 않는다. 응답 코드와 무관하게 1회다. `hours`는 칸의 시작 시각(UTC 정시)을 오래된 것부터
 * 1시간 간격으로 `window_hours`개 나열하고, 마지막 칸은 조회 시각이 속한(진행 중인) 칸이다.
 * 호출 0인 고객사도 `items`에 있다(total_calls 내림차순 → 이름 → ID) — 상위 N · 나머지 묶기는 FE가 한다.
 */
export interface ApiUsageSummary {
  window_hours: number;
  hours: IsoDateTime[];
  retention_days: number;
  items: TenantApiUsage[];
}

export interface PlatformOverviewResponse {
  generated_at: IsoDateTime;
  tenants: PlatformTenantCounts;
  collection: PlatformCollectionCounts;
  incidents: PlatformIncidentCounts;
  api_usage: ApiUsageSummary;
}
