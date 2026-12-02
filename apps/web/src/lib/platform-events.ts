// 플랫폼 활동 로그 화면(app/platform-events · #589 E)의 표기와 질의. 원천은 GET /api/v1/platform-events다
// (types/api.ts 활동 로그 구역). 고객사 계정의 로그 화면(app/logs · lib/activity-log.ts)과는 다른 기록이다.
//
// 행동은 서버에서 더하기만 하는 목록이라 화면이 아는 것보다 새 값이 먼저 올 수 있다. 표기 함수는 모르는 값을
// 받아도 원래 코드를 그대로 돌려준다(화면이 깨지지 않게).

import type { EnumLabel } from './enum-labels.ts';
import type {
  PlatformActorKind,
  PlatformEventAction,
  PlatformEventActor,
  PlatformEventCategory,
  PlatformEventItem,
  PlatformEventOutcome,
  PlatformEventsQuery,
  PlatformEventTargetType,
} from '../types/api.ts';

export const PLATFORM_EVENTS_PATH = '/platform-events';

export const PLATFORM_EVENT_CATEGORY_LABELS: Record<PlatformEventCategory, string> = {
  AUTH: '로그인 · 인증',
  ACCESS: '권한 거절',
  USER_ADMIN: '계정 관리',
  TENANT_ADMIN: '고객사 관리',
  INCIDENT: '인시던트',
  ACTION: '조치',
  SUPPORT: '신청 · 문의',
  COLLECTION: '수집',
  NOTIFICATION: '알림',
};

/** 행동별 표기와 분류(서버 schemas.platform_events.ACTION_SPECS의 category). 분류는 행동 필터를 좁힐 때 쓴다. */
export const PLATFORM_EVENT_ACTIONS: Record<PlatformEventAction, { label: string; category: PlatformEventCategory }> = {
  AUTH_LOGIN: { label: '로그인', category: 'AUTH' },
  AUTH_MFA: { label: '2단계 인증', category: 'AUTH' },
  AUTH_LOGOUT: { label: '로그아웃', category: 'AUTH' },
  AUTH_PASSWORD_RESET: { label: '비밀번호 재설정', category: 'AUTH' },
  AUTH_TOTP_RECOVERY: { label: '인증 앱 초기화', category: 'AUTH' },
  ACCESS_FORBIDDEN: { label: '권한 없음(403)', category: 'ACCESS' },
  ACCESS_OUT_OF_SCOPE: { label: '범위 밖 접근(404)', category: 'ACCESS' },
  USER_INVITE: { label: '초대', category: 'USER_ADMIN' },
  USER_INVITE_RESEND: { label: '초대 다시 보내기', category: 'USER_ADMIN' },
  USER_ROLE_CHANGE: { label: '역할 변경', category: 'USER_ADMIN' },
  USER_STATUS_CHANGE: { label: '계정 상태 변경', category: 'USER_ADMIN' },
  USER_SESSIONS_REVOKE: { label: '세션 회수', category: 'USER_ADMIN' },
  USER_PLATFORM_ROLE_CHANGE: { label: '플랫폼 등급 변경', category: 'USER_ADMIN' },
  USER_GROUP_ASSIGNMENTS_CHANGE: { label: '담당 그룹 변경', category: 'USER_ADMIN' },
  USER_PERMISSIONS_CHANGE: { label: '기능 권한 변경', category: 'USER_ADMIN' },
  TENANT_GROUP_CREATE: { label: '고객사 그룹 생성', category: 'TENANT_ADMIN' },
  TENANT_GROUP_DELETE: { label: '고객사 그룹 삭제', category: 'TENANT_ADMIN' },
  TENANT_GROUP_ASSIGNMENT_CHANGE: { label: '고객사 그룹 지정', category: 'TENANT_ADMIN' },
  TENANT_CREATE: { label: '고객사 생성', category: 'TENANT_ADMIN' },
  TENANT_UPDATE: { label: '고객사 수정', category: 'TENANT_ADMIN' },
  TENANT_SUSPEND: { label: '고객사 정지', category: 'TENANT_ADMIN' },
  TENANT_RESUME: { label: '고객사 재개', category: 'TENANT_ADMIN' },
  TENANT_VERIFY: { label: '연결 확인', category: 'TENANT_ADMIN' },
  TENANT_AUTO_ACTION_CHANGE: { label: '자동 조치 변경', category: 'TENANT_ADMIN' },
  TENANT_DELETE: { label: '고객사 삭제', category: 'TENANT_ADMIN' },
  INCIDENT_CREATE: { label: '인시던트 발생', category: 'INCIDENT' },
  INCIDENT_ANALYZE: { label: 'AI 분석', category: 'INCIDENT' },
  INCIDENT_RESOLVE: { label: '인시던트 종료', category: 'INCIDENT' },
  INCIDENT_EVIDENCE_EXPORT: { label: '근거 내보내기', category: 'INCIDENT' },
  INCIDENT_REPORT_DRAFT_GENERATE: { label: '신고 초안 생성', category: 'INCIDENT' },
  INCIDENT_REPORT_DRAFT_DOWNLOAD: { label: '신고 초안 내려받기', category: 'INCIDENT' },
  INCIDENT_ESCALATE: { label: '사람 확인으로 넘김', category: 'INCIDENT' },
  ACTION_APPROVE: { label: '조치 승인', category: 'ACTION' },
  ACTION_AUTO_TRIGGER: { label: '자동 조치 발동', category: 'ACTION' },
  ACTION_BLOCK: { label: '조치 차단', category: 'ACTION' },
  ACTION_COMPLETE: { label: '조치 종료', category: 'ACTION' },
  ACTION_ROLLBACK: { label: '조치 원복', category: 'ACTION' },
  SIGNUP_REQUEST_CREATE: { label: '도입 신청 접수', category: 'SUPPORT' },
  SIGNUP_REQUEST_DECIDE: { label: '도입 신청 판정', category: 'SUPPORT' },
  INQUIRY_CREATE: { label: '문의 접수', category: 'SUPPORT' },
  INQUIRY_STATUS_CHANGE: { label: '문의 상태 변경', category: 'SUPPORT' },
  INQUIRY_NOTE_ADD: { label: '문의 메모 추가', category: 'SUPPORT' },
  COLLECTION_RUN: { label: '수집 회차', category: 'COLLECTION' },
  NOTIFICATION_SEND: { label: '알림 발송', category: 'NOTIFICATION' },
};

export const PLATFORM_EVENT_OUTCOME_LABELS: Record<PlatformEventOutcome, EnumLabel> = {
  SUCCEEDED: { label: '성공', tone: 'green' },
  DENIED: { label: '거절', tone: 'orange' },
  FAILED: { label: '실패', tone: 'red' },
};

export const PLATFORM_ACTOR_KIND_LABELS: Record<PlatformActorKind, string> = {
  USER: '사람',
  SYSTEM: '시스템',
  ANONYMOUS: '로그인 전',
};

export const PLATFORM_EVENT_TARGET_TYPE_LABELS: Record<PlatformEventTargetType, string> = {
  USER: '계정',
  TENANT: '고객사',
  INCIDENT: '인시던트',
  EXECUTION: '조치 실행',
  SIGNUP_REQUEST: '도입 신청',
  INQUIRY: '문의',
  COLLECTION_RUN: '수집 회차',
  NOTIFICATION: '알림',
  TENANT_GROUP: '고객사 그룹',
};

function lookup<V>(map: Record<string, V>, key: string): V | undefined {
  return Object.prototype.hasOwnProperty.call(map, key) ? map[key] : undefined;
}

export const actionLabel = (action: string): string => lookup(PLATFORM_EVENT_ACTIONS, action)?.label ?? action;
export const categoryLabel = (category: string): string => lookup(PLATFORM_EVENT_CATEGORY_LABELS, category) ?? category;
export const actorKindLabel = (kind: string): string => lookup(PLATFORM_ACTOR_KIND_LABELS, kind) ?? kind;
export const targetTypeLabel = (type: string): string => lookup(PLATFORM_EVENT_TARGET_TYPE_LABELS, type) ?? type;
export const outcomeLabel = (outcome: string): EnumLabel =>
  lookup(PLATFORM_EVENT_OUTCOME_LABELS, outcome) ?? { label: outcome, tone: 'gray' };

/**
 * 행동 필터의 선택지. 분류를 골랐으면 그 분류의 행동만 낸다. 범위 밖 404 행은 서버가 중앙 관리계정에게만 주므로
 * (ADR-0013 §6) 관리자 직원계정에게는 고르면 늘 빈 목록인 선택지를 내지 않는다.
 */
export function actionOptions(category: PlatformEventCategory | '', centralAdmin: boolean): PlatformEventAction[] {
  return (Object.keys(PLATFORM_EVENT_ACTIONS) as PlatformEventAction[]).filter(
    (action) =>
      (category === '' || PLATFORM_EVENT_ACTIONS[action].category === category) &&
      (centralAdmin || action !== 'ACCESS_OUT_OF_SCOPE'),
  );
}

/** 사람 행위자의 계정 종류(기록 시점 값). 사람이 아니면 null. */
export function actorAccountLabel(actor: PlatformEventActor): string | null {
  if (actor.kind !== 'USER') return null;
  if (actor.account_type === 'PLATFORM') {
    return actor.platform_role === 'CENTRAL_ADMIN' ? '중앙 관리계정' : actor.platform_role === 'TENANT_MANAGER' ? '관리자 직원계정' : '플랫폼 계정';
  }
  if (actor.account_type === 'TENANT') return '고객사 계정';
  return '미지정 계정';
}

/** 화면이 고른 조건. 빈 문자열 · null은 그 조건을 걸지 않는다. */
export interface PlatformEventFilters {
  /** 최근 며칠. 0이면 기간을 걸지 않는다. */
  days: number;
  category: PlatformEventCategory | '';
  action: PlatformEventAction | '';
  outcome: PlatformEventOutcome | '';
  actorKind: PlatformActorKind | '';
  tenantId: string;
  /** 행 상세에서 고른 행위자(사람). 표시용 이메일을 함께 둔다. */
  actor: { userId: string; email: string } | null;
  target: { type: PlatformEventTargetType; id: string } | null;
}

export const EMPTY_PLATFORM_EVENT_FILTERS: PlatformEventFilters = {
  days: 7,
  category: '',
  action: '',
  outcome: '',
  actorKind: '',
  tenantId: '',
  actor: null,
  target: null,
};

/**
 * 첫 쪽 질의. 기간의 시작 시각을 여기서 한 번 정한다. 다음 쪽은 이 질의에 커서만 더해 부른다(커서는 같은 조건을
 * 전제로 한다). 대상 ID는 대상 종류와 함께만 싣는다(서버가 종류 없는 ID를 422로 거절한다).
 */
export function platformEventsQuery(filters: PlatformEventFilters, nowMs: number): PlatformEventsQuery {
  const query: PlatformEventsQuery = {};
  if (filters.days > 0) query.since = new Date(nowMs - filters.days * 24 * 3600_000).toISOString();
  if (filters.category !== '') query.category = filters.category;
  if (filters.action !== '') query.action = filters.action;
  if (filters.outcome !== '') query.outcome = filters.outcome;
  if (filters.actorKind !== '') query.actor_kind = filters.actorKind;
  if (filters.actor !== null) query.actor_user_id = filters.actor.userId;
  if (filters.tenantId !== '') query.tenant_id = filters.tenantId;
  if (filters.target !== null) {
    query.target_type = filters.target.type;
    query.target_id = filters.target.id;
  }
  return query;
}

/** 줄바꿈 · 제어 문자 · 방향 바꿈 문자처럼 보이지 않는 글자. 받은 그대로의 값(브라우저 정보 등)에 섞여 올 수 있다. */
function invisible(code: number): boolean {
  return (
    code <= 0x1f ||
    (code >= 0x7f && code <= 0x9f) ||
    (code >= 0x200b && code <= 0x200f) ||
    (code >= 0x2028 && code <= 0x202e) ||
    (code >= 0x2060 && code <= 0x2069) ||
    code === 0xfeff
  );
}

/**
 * 받은 값을 글자로만 보이게 한다. 마크업은 React가 글자로 출력하고(innerHTML을 쓰지 않는다), 여기서는 보이지 않는
 * 글자를 `\uXXXX`로 드러내 방향 바꿈 문자로 앞뒤 글자를 뒤집어 보이게 하는 값을 막는다. 값은 지우지 않는다.
 */
export function plainText(value: string): string {
  let out = '';
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    out += invisible(code) ? `\\u${code.toString(16).padStart(4, '0')}` : char;
  }
  return out;
}

const DETAIL_LABELS: Record<string, string> = {
  reason_code: '사유 코드',
  before: '변경 전',
  after: '변경 후',
  changed_fields: '바뀐 항목',
  result: '확인 결과',
  method: '메서드',
  path: '경로',
  decision: '판정',
  format: '형식',
  evidence_count: '근거 수',
  trigger_reason: '넘긴 사유',
  region: '리전',
  status: '회차 상태',
  tenant_ids: '그룹이 풀린 고객사',
  staff_user_ids: '담당이 지워진 직원',
};

function detailValue(value: unknown): string {
  if (value === null || value === undefined) return '없음';
  if (Array.isArray(value)) return value.length === 0 ? '없음' : value.map(detailValue).join(', ');
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

/** 행동별 `details`를 라벨 · 값 줄로 편다. 모르는 칸도 이름 그대로 싣는다. */
export function detailRows(details: Record<string, unknown>): { key: string; label: string; value: string }[] {
  return Object.entries(details).map(([key, value]) => ({
    key,
    label: lookup(DETAIL_LABELS, key) ?? key,
    value: plainText(detailValue(value)),
  }));
}

/**
 * 실제 접속지 설정(#589 D · PR #654)이 dev에 들어온 시각. 이보다 앞선 행은 어느 배포에서든 소켓 주소(프록시 뒤면
 * 프록시 주소)다. 행은 고쳐 쓰지 않아 그 값이 그대로 남는다. 운영 플랫폼의 첫 행(11/18)은 이 뒤다(#589 11/20 코멘트).
 */
export const VIEWER_ADDRESS_SINCE = '2026-11-16T07:44:46Z';

/** 접속지 칸에 함께 적을 경고. 덧붙일 것이 없으면 null. */
export function sourceIpNote(item: Pick<PlatformEventItem, 'occurred_at' | 'category' | 'source_ip'>): string | null {
  if (item.source_ip === null) return null;
  if (Date.parse(item.occurred_at) < Date.parse(VIEWER_ADDRESS_SINCE)) {
    return '실제 접속지 설정 전의 기록입니다. 프록시 뒤였다면 프록시 주소입니다.';
  }
  // 권한 거절은 화면 서버가 대신 부른 조회에서도 남는다. 그 요청은 플랫폼에서 다시 들어오므로 나가는 주소가 찍힌다.
  if (item.category === 'ACCESS') return '화면 서버가 대신 부른 요청이면 플랫폼의 나가는 주소입니다.';
  return null;
}

/** 요청 ID 칸의 경고. 클라이언트가 X-Request-ID로 정할 수 있는 값이라 행끼리 잇는 근거로 쓰지 않는다. */
export const REQUEST_ID_NOTE = '클라이언트가 정할 수 있는 값이라, 같아도 같은 요청이라는 증거가 아닙니다.';
