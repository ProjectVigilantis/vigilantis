// 계정별 화면 권한(#492 PR 2 · PR 5). **화면 편의일 뿐이다** — 실제 차단과 범위는 서버(403 `AUTH_FORBIDDEN` ·
// 범위 밖 404)가 요청마다 다시 판정한다. `/me` 값은 낡을 수 있으므로 여기서 연 버튼도 서버가 거절할 수 있다.
//
// 플랫폼 계정은 `platform_role`(CENTRAL_ADMIN · TENANT_MANAGER)과 담당 배정(`assigned_tenant_ids`)으로만 가른다 —
// 플랫폼 계정의 호환 역할 `role=ADMIN`은 권한의 근거가 아니다. 고객사(TENANT) 계정은 기존 역할(`role`)로 가른다.
//
// 판정은 두 층이다. 넓은 자격(`hasCustomerScope` · `canManageUsers` · `canOperate`)은 메뉴 · 화면을 열지 정하고,
// 대상별 권한(`canAccessTenant` · `canManageUsersOf`)은 특정 고객 · 고객사 사용자에 대한 버튼을 그릴지 정한다.
// 담당 고객이 없는 고객 담당자는 넓은 자격부터 없다 — 고객 데이터 · 조치 · 사용자 관리를 열지 않는다.
//
// (#572 5번) 서버가 기능 권한으로 거르는 자리(조치 실행 · 인시던트 종료 · 문의 등록)와 고객사 계정의 관제 · 로그 메뉴는
// 역할 위에 `/me`의 `permissions`를 더 본다(`hasPermission`). 역할 판정을 먼저 두어 배정 없음 · 조회 전용 문구를 지킨다.

import type { CurrentUserResponse, FeaturePermission } from '../types/api.ts';

/** 계정 종류 · 역할 · 플랫폼 등급 · 담당 배정 — 화면 판정에 쓰는 `/me` 값. */
export type AccessSubject = Pick<CurrentUserResponse, 'account_type' | 'role' | 'platform_role' | 'assigned_tenant_ids'>;

/** 플랫폼 고객 범위 판정에 쓰는 값. */
export type PlatformSubject = Pick<CurrentUserResponse, 'account_type' | 'platform_role' | 'assigned_tenant_ids'>;

/** 고객사 사용자에 대한 대상별 판정 — 고객사 ADMIN의 자기 소속(`tenant_id`)까지 본다. */
export type UserAdminSubject = AccessSubject & Pick<CurrentUserResponse, 'tenant_id'>;

/**
 * 화면 용어(2026-11-02 PM 개정 · 10/29의 관리자 · 관리자 직원 · 고객사 직원을 대체). 로그인 계정은 넷이다.
 *   중앙 관리계정     우리 회사 쪽 총괄 계정. 거의 모든 권한을 갖는다
 *   관리자 직원계정   중앙 관리계정 아래의 우리 회사 직원 계정. 배정된 고객사만 다룬다
 *   고객사 중앙계정   고객사의 총괄 계정. 자기 고객사의 자산 · 계정을 다룬다
 *   고객사 직원계정   고객사 직원의 계정. 맡은 권한(조치 · 조회 전용)만 갖는다
 * "고객사"는 플랫폼에 등록된 회사(테넌트) 자체이고 로그인 계정이 아니다. 고객사 중앙계정과 직원계정을 함께 부를 때는
 * "고객사 계정"이라고 쓴다.
 *
 * 서버 계약과의 대응(#492): 중앙 관리계정 = `PLATFORM` + `platform_role=CENTRAL_ADMIN`, 관리자 직원계정 = `PLATFORM` +
 * `platform_role=TENANT_MANAGER`, 고객사 중앙계정 = `TENANT` + `role=ADMIN`, 고객사 직원계정 = `TENANT` + `OPERATOR` ·
 * `VIEWER`. 플랫폼 계정의 호환 역할 `role=ADMIN`으로는 가르지 않는다.
 */
export type AccountKind = 'CENTRAL_ADMIN' | 'TENANT_MANAGER' | 'TENANT_ADMIN' | 'TENANT_STAFF';

export const ACCOUNT_KIND_LABELS: Record<AccountKind, string> = {
  CENTRAL_ADMIN: '중앙 관리계정',
  TENANT_MANAGER: '관리자 직원계정',
  TENANT_ADMIN: '고객사 중앙계정',
  TENANT_STAFF: '고객사 직원계정',
};

export function accountKind(user: Pick<CurrentUserResponse, 'account_type' | 'platform_role' | 'role'>): AccountKind {
  if (user.account_type === 'TENANT') return user.role === 'ADMIN' ? 'TENANT_ADMIN' : 'TENANT_STAFF';
  return user.platform_role === 'CENTRAL_ADMIN' ? 'CENTRAL_ADMIN' : 'TENANT_MANAGER';
}

/** 조회 전용 계정의 비활성 버튼 문구. */
export const VIEWER_ACTION_BLOCKED = '조회 전용 계정은 조치할 수 없습니다.';
/** 담당 고객이 없는 고객 담당자의 비활성 버튼 문구. */
export const UNASSIGNED_ACTION_BLOCKED = '담당 고객사가 배정되지 않아 조치할 수 없습니다.';
/**
 * 조치 요청이 서버 403 `AUTH_FORBIDDEN`으로 거절됐을 때의 문구. 이유가 역할(조회 전용)인지 담당 범위인지 응답만으로는
 * 알 수 없어 둘 다 말한다 — 플랫폼 계정에게 "조회 전용 계정"이라고 단정하지 않는다.
 */
export const ACTION_FORBIDDEN = '이 계정으로는 이 조치를 할 수 없습니다. 기능 권한이 없거나 담당 고객사가 아닐 수 있습니다.';
const ROLE_PENDING = '권한을 확인한 뒤 조치할 수 있습니다.';

/**
 * 플랫폼 운영자인가. `account_type`으로만 가른다 — ADMIN 역할이나 소속 없음(NULL)은 플랫폼 권한이 아니다(#492).
 * 등급 · 배정과 무관한 계정 종류 판정이다(고객 관리 메뉴 · 첫 화면). 고객 데이터 범위는 `hasCustomerScope`다.
 */
export function isPlatform(user: Pick<CurrentUserResponse, 'account_type'> | null | undefined): boolean {
  return user?.account_type === 'PLATFORM';
}

/** 중앙 관리자인가 — 전체 고객 · 고객 생성. 배정 목록(언제나 빈 목록)이 아니라 등급으로 판정한다. */
export function isCentralAdmin(user: PlatformSubject | null | undefined): boolean {
  return user?.account_type === 'PLATFORM' && user.platform_role === 'CENTRAL_ADMIN';
}

const isTenantManager = (user: PlatformSubject | null | undefined): user is PlatformSubject =>
  user?.account_type === 'PLATFORM' && user.platform_role === 'TENANT_MANAGER';

/** 담당 고객이 하나도 없는 고객 담당자인가 — 고객 데이터 · 조치 · 사용자 관리가 없는 상태를 보일 때 쓴다. */
export function isUnassignedManager(user: PlatformSubject | null | undefined): boolean {
  return isTenantManager(user) && user.assigned_tenant_ids.length === 0;
}

/**
 * 고객 범위가 있는 플랫폼 계정인가(넓은 자격) — 중앙 관리자, 또는 담당 고객이 하나 이상인 고객 담당자.
 * 업무 화면 · 실시간 연결(lib/home-path.ts `businessOpen`), 고객사 사용자 관리, 기존 계정 연결(복구), 조치 자격을
 * 열지 정한다. 특정 고객에 대한 권한은 `canAccessTenant`다.
 */
export function hasCustomerScope(user: PlatformSubject | null | undefined): boolean {
  return isCentralAdmin(user) || (isTenantManager(user) && user.assigned_tenant_ids.length > 0);
}

/**
 * 이 고객을 다룰 수 있나(대상별) — 중앙 관리자는 모든 고객, 고객 담당자는 배정된 고객만. 고객 ID(UUID)는 대소문자를
 * 가리지 않고 비교한다. 서버가 돌려준 고객이어도 배정 스냅샷에 없으면 버튼을 그리지 않는다(서버가 다시 판정한다).
 */
export function canAccessTenant(user: PlatformSubject | null | undefined, tenantId: string): boolean {
  if (isCentralAdmin(user)) return true;
  if (!isTenantManager(user)) return false;
  const target = tenantId.toLowerCase();
  return user.assigned_tenant_ids.some((id) => id.toLowerCase() === target);
}

/** 고객 추가(생성) — 중앙 관리자만. 새 고객은 어떤 담당자에게도 자동 배정되지 않는다. */
export function canCreateTenant(user: PlatformSubject | null | undefined): boolean {
  return isCentralAdmin(user);
}

/**
 * 사용자 관리를 열 계정 — 중앙 관리계정, 또는 고객사 ADMIN(자기 고객사만). 서버 관문(`auth.permissions.is_user_manager`,
 * #572 9번)과 같은 판정이다. 고객 담당자(TENANT_MANAGER)와 고객사 OPERATOR · VIEWER는 아니다.
 * 메뉴와 `GET /users` 호출 여부를 정한다. 이 판정이 서버보다 넓으면 화면을 그릴 때마다 403이 나고, 그 403은 활동
 * 로그(`ACCESS_FORBIDDEN`)에 한 행씩 쌓인다(#589). 확인 전(null)이면 열지 않는다.
 */
export function canManageUsers(user: AccessSubject | null | undefined): boolean {
  if (!user) return false;
  return isCentralAdmin(user) || (user.account_type === 'TENANT' && user.role === 'ADMIN');
}

/**
 * 이 고객사의 사용자를 관리할 수 있나(대상별) — 플랫폼 계정은 `canAccessTenant`, 고객사 ADMIN은 자기 고객사만.
 * 대상의 고객을 모르면(null) 아니다.
 */
export function canManageUsersOf(user: UserAdminSubject | null | undefined, tenantId: string | null): boolean {
  if (!user || tenantId === null) return false;
  if (user.account_type === 'PLATFORM') return canAccessTenant(user, tenantId);
  return user.role === 'ADMIN' && user.tenant_id === tenantId;
}

/** 고객 설정(T-7)을 볼 수 있나 · 바꿀 수 있나. */
export interface SettingsAccess {
  read: boolean;
  write: boolean;
}

const NO_SETTINGS_ACCESS: SettingsAccess = { read: false, write: false };

/**
 * 이 고객의 설정에 대한 대상별 권한. 플랫폼 계정은 `canAccessTenant`(중앙 관리자 전체 · 담당자는 배정 고객만)로
 * 읽기 · 쓰기를 함께 갖는다. 고객사 계정은 자기 고객사만 — ADMIN은 읽기 · 쓰기, OPERATOR · VIEWER는 읽기만.
 * 계정을 모르면(null) 아무것도 없다. 실제 판정은 서버(403 · 범위 밖 404)다.
 */
export function tenantSettingsAccess(user: UserAdminSubject | null | undefined, tenantId: string): SettingsAccess {
  if (!user) return NO_SETTINGS_ACCESS;
  if (user.account_type === 'PLATFORM') {
    const scoped = canAccessTenant(user, tenantId);
    return { read: scoped, write: scoped };
  }
  if (user.tenant_id === null || user.tenant_id.toLowerCase() !== tenantId.toLowerCase()) return NO_SETTINGS_ACCESS;
  return { read: true, write: user.role === 'ADMIN' };
}

/**
 * 실행 · 복구 · 종료를 누를 수 있는 계정(넓은 자격). 플랫폼 계정은 등급 · 배정(`hasCustomerScope`)으로, 고객사
 * 계정은 역할(ADMIN · OPERATOR)로 판정한다. 계정을 아직 모르면(null) 누를 수 없다. 인시던트는 고객 ID를 싣지 않아
 * 대상별 판정은 서버가 한다(범위 밖이면 403 · 404).
 */
export function canOperate(user: AccessSubject | null | undefined): boolean {
  if (!user) return false;
  if (user.account_type === 'PLATFORM') return hasCustomerScope(user);
  return user.role === 'ADMIN' || user.role === 'OPERATOR';
}

/**
 * 플랫폼 상태 · API 이상 호출을 볼 계정: 중앙 관리계정(PLATFORM · CENTRAL_ADMIN)만.
 * 서버 `GET /platform/overview`가 require_central_admin이라 관리자 직원계정은 403이다(PR #599). 2026-11-03 초안은
 * 조치 권한이 있는 관리자 직원계정도 넣었으나, 서버 계약에 맞춰 좁혔다. 고객사 계정은 관리자 대시보드를 열지 않는다.
 */
export function canViewPlatformStatus(user: AccessSubject | null | undefined): boolean {
  return user?.account_type === 'PLATFORM' && isCentralAdmin(user);
}

/**
 * 플랫폼 활동 로그(app/platform-events)를 볼 계정: 중앙 관리계정과 관리자 직원계정. 서버 `GET /platform-events`가
 * require_tenant_management(등급만 본다)라 담당 고객사가 없는 관리자 직원계정도 연다(본인 행만 온다).
 * 고객사 계정은 403이고, 그 403도 활동 로그에 한 행으로 남으므로 화면이 부르지 않는다.
 */
export function canViewPlatformEvents(user: PlatformSubject | null | undefined): boolean {
  return isCentralAdmin(user) || isTenantManager(user);
}

/** 근거 내려받기 비활성 문구. */
export const EVIDENCE_EXPORT_BLOCKED = '조치 실행 권한이 있는 계정만 근거를 내려받을 수 있습니다.';

/**
 * 근거 내려받기(#488)를 막는 이유. 서버는 역할이 아니라 기능 권한 `EXECUTE_ACTION`으로 거른다 — 조치 실행 권한을
 * 받지 못한 OPERATOR도 `canOperate`는 통과하므로 `/me`의 `permissions`를 본다. 내려받을 수 있으면 null.
 */
export function evidenceExportBlockedReason(
  user: Pick<CurrentUserResponse, 'permissions'> | null | undefined,
): string | null {
  if (!user) return ROLE_PENDING;
  return user.permissions.includes('EXECUTE_ACTION') ? null : EVIDENCE_EXPORT_BLOCKED;
}

/** 조치 버튼을 막는 이유. 누를 수 있으면 null. */
export function operateBlockedReason(user: AccessSubject | null | undefined): string | null {
  if (canOperate(user)) return null;
  if (!user) return ROLE_PENDING;
  if (user.account_type === 'PLATFORM') return isUnassignedManager(user) ? UNASSIGNED_ACTION_BLOCKED : ACTION_FORBIDDEN;
  return VIEWER_ACTION_BLOCKED;
}

/** 기능 권한 판정에 쓰는 `/me` 값. */
export type PermissionSubject = Pick<CurrentUserResponse, 'permissions'>;

/** `/me`의 `permissions`에 이 기능이 있나. 계정을 모르면 없다. */
export function hasPermission(user: PermissionSubject | null | undefined, feature: FeaturePermission): boolean {
  return user?.permissions.includes(feature) ?? false;
}

export const EXECUTE_ACTION_BLOCKED = '조치 실행 권한이 없는 계정입니다.';
export const RESOLVE_INCIDENT_BLOCKED = '인시던트 종료 권한이 없는 계정입니다.';

const featureBlockedReason = (
  user: (AccessSubject & PermissionSubject) | null | undefined,
  feature: FeaturePermission,
  blocked: string,
): string | null => operateBlockedReason(user) ?? (hasPermission(user, feature) ? null : blocked);

/** 조치 실행 · 복구 버튼을 막는 이유(서버 `POST /actions/execute`의 `EXECUTE_ACTION`). 누를 수 있으면 null. */
export function executeBlockedReason(user: (AccessSubject & PermissionSubject) | null | undefined): string | null {
  return featureBlockedReason(user, 'EXECUTE_ACTION', EXECUTE_ACTION_BLOCKED);
}

/** 인시던트 종료 버튼을 막는 이유(서버 `POST /incidents/{id}/resolve`의 `RESOLVE_INCIDENT`). 누를 수 있으면 null. */
export function resolveBlockedReason(user: (AccessSubject & PermissionSubject) | null | undefined): string | null {
  return featureBlockedReason(user, 'RESOLVE_INCIDENT', RESOLVE_INCIDENT_BLOCKED);
}

/** 막는 이유 여럿을 한 줄로. 같은 문구는 한 번만 쓴다. 없으면 null. */
export function joinBlockedReasons(...reasons: (string | null)[]): string | null {
  const unique = [...new Set(reasons.filter((r): r is string => r !== null))];
  return unique.length === 0 ? null : unique.join(' ');
}

/** 문의 등록(사이드바 문의하기)을 그릴까. 서버 `POST /inquiries`는 고객사 계정의 `CREATE_INQUIRY`만 받는다. */
export function canCreateInquiry(
  user: (Pick<CurrentUserResponse, 'account_type'> & PermissionSubject) | null | undefined,
): boolean {
  return user?.account_type === 'TENANT' && hasPermission(user, 'CREATE_INQUIRY');
}
