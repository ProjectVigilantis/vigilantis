// 역할별 조치 가능 여부 — `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  canViewPlatformEvents,
  canViewPlatformStatus,
  ACTION_FORBIDDEN,
  EVIDENCE_EXPORT_BLOCKED,
  EXECUTE_ACTION_BLOCKED,
  RESOLVE_INCIDENT_BLOCKED,
  UNASSIGNED_ACTION_BLOCKED,
  VIEWER_ACTION_BLOCKED,
  canAccessTenant,
  canCreateTenant,
  canManageUsers,
  canManageUsersOf,
  canCreateInquiry,
  canOperate,
  evidenceExportBlockedReason,
  executeBlockedReason,
  hasPermission,
  joinBlockedReasons,
  resolveBlockedReason,
  hasCustomerScope,
  isCentralAdmin,
  isPlatform,
  isUnassignedManager,
  operateBlockedReason,
  tenantSettingsAccess,
  type PermissionSubject,
  type AccessSubject,
  type UserAdminSubject,
} from './roles.ts';

const TENANT_A = '123e4567-e89b-12d3-a456-426614174000';
const TENANT_B = '223e4567-e89b-12d3-a456-426614174000';
const TENANT_C = '323e4567-e89b-12d3-a456-426614174000';

// 플랫폼 계정은 호환 역할 ADMIN을 그대로 싣는다 — 권한은 platform_role과 담당 배정에서만 나와야 한다.
// 중앙 관리자의 배정 목록은 계약상 언제나 빈 목록이다(빈 목록 = 전체가 아니라 등급으로 판정).
const central: AccessSubject = {
  account_type: 'PLATFORM',
  role: 'ADMIN',
  platform_role: 'CENTRAL_ADMIN',
  assigned_tenant_ids: [],
};
const manager = (...assigned: string[]): AccessSubject => ({
  account_type: 'PLATFORM',
  role: 'ADMIN',
  platform_role: 'TENANT_MANAGER',
  assigned_tenant_ids: assigned,
});
const unassigned = manager();
const tenant = (role: 'ADMIN' | 'OPERATOR' | 'VIEWER', tenant_id = TENANT_A): UserAdminSubject => ({
  account_type: 'TENANT',
  tenant_id,
  role,
  platform_role: null,
  assigned_tenant_ids: [],
});

test('중앙 관리자는 등급으로 판정한다 — 빈 배정 목록이어도 전체 고객 범위다', () => {
  assert.equal(isCentralAdmin(central), true);
  assert.equal(hasCustomerScope(central), true);
  for (const tenantId of [TENANT_A, TENANT_B, TENANT_C]) assert.equal(canAccessTenant(central, tenantId), true, tenantId);
  assert.equal(isUnassignedManager(central), false);
});

test('고객 담당자는 배정된 고객만 — 넓은 자격(하나 이상 배정)과 대상별 권한을 따로 판정한다', () => {
  const assigned = manager(TENANT_A, TENANT_B);
  assert.equal(isCentralAdmin(assigned), false);
  assert.equal(hasCustomerScope(assigned), true);
  assert.equal(canAccessTenant(assigned, TENANT_A), true);
  assert.equal(canAccessTenant(assigned, TENANT_B), true);
  assert.equal(canAccessTenant(assigned, TENANT_C), false);
  // UUID 표기의 대소문자는 같은 고객이다.
  assert.equal(canAccessTenant(assigned, TENANT_A.toUpperCase()), true);
  assert.equal(isUnassignedManager(assigned), false);
});

test('담당 고객이 없는 고객 담당자는 고객 범위가 없다 — 어떤 고객도 다루지 못한다', () => {
  assert.equal(isUnassignedManager(unassigned), true);
  assert.equal(hasCustomerScope(unassigned), false);
  assert.equal(canAccessTenant(unassigned, TENANT_A), false);
  assert.equal(canCreateTenant(unassigned), false);
});

test('고객사 계정 · 계정 미상은 플랫폼 고객 범위가 없다', () => {
  for (const subject of [tenant('ADMIN'), null, undefined]) {
    assert.equal(hasCustomerScope(subject), false);
    assert.equal(canAccessTenant(subject, TENANT_A), false);
    assert.equal(isCentralAdmin(subject), false);
    assert.equal(isUnassignedManager(subject), false);
  }
});

test('고객 추가는 중앙 관리자만', () => {
  assert.equal(canCreateTenant(central), true);
  assert.equal(canCreateTenant(manager(TENANT_A)), false);
  assert.equal(canCreateTenant(tenant('ADMIN')), false);
  assert.equal(canCreateTenant(null), false);
});

test('사용자 관리는 중앙 관리계정과 고객사 ADMIN — 서버 관문(#572 9번)과 같다. 고객 담당자는 배정이 있어도 아니다', () => {
  assert.equal(canManageUsers(central), true);
  assert.equal(canManageUsers(manager(TENANT_A)), false);
  assert.equal(canManageUsers(unassigned), false);
  assert.equal(canManageUsers(tenant('ADMIN')), true);
  for (const role of ['OPERATOR', 'VIEWER'] as const) {
    assert.equal(canManageUsers(tenant(role)), false, role);
  }
  assert.equal(canManageUsers(null), false);
  assert.equal(canManageUsers(undefined), false);
});

test('고객사 사용자 대상별 관리 — 중앙 관리자 전체 · 담당자는 배정된 고객 · 고객사 ADMIN은 자기 고객사', () => {
  assert.equal(canManageUsersOf({ ...central, tenant_id: null }, TENANT_C), true);
  const assigned = { ...manager(TENANT_A), tenant_id: null };
  assert.equal(canManageUsersOf(assigned, TENANT_A), true);
  assert.equal(canManageUsersOf(assigned, TENANT_B), false);
  assert.equal(canManageUsersOf({ ...unassigned, tenant_id: null }, TENANT_A), false);
  assert.equal(canManageUsersOf(tenant('ADMIN', TENANT_A), TENANT_A), true);
  assert.equal(canManageUsersOf(tenant('ADMIN', TENANT_A), TENANT_B), false);
  assert.equal(canManageUsersOf(tenant('OPERATOR', TENANT_A), TENANT_A), false);
  // 대상의 고객을 모르거나 계정을 모르면 아니다.
  assert.equal(canManageUsersOf({ ...central, tenant_id: null }, null), false);
  assert.equal(canManageUsersOf(null, TENANT_A), false);
});

test('고객 설정 — 플랫폼은 담당 범위로 읽기 · 쓰기, 고객사는 자기 고객만 ADMIN 쓰기 · OPERATOR · VIEWER 읽기', () => {
  const none = { read: false, write: false };
  const full = { read: true, write: true };
  assert.deepEqual(tenantSettingsAccess({ ...central, tenant_id: null }, TENANT_C), full);
  const assigned = { ...manager(TENANT_A), tenant_id: null };
  assert.deepEqual(tenantSettingsAccess(assigned, TENANT_A.toUpperCase()), full);
  assert.deepEqual(tenantSettingsAccess(assigned, TENANT_B), none);
  // 배정이 없으면 어떤 고객도 아니다.
  assert.deepEqual(tenantSettingsAccess({ ...unassigned, tenant_id: null }, TENANT_A), none);

  assert.deepEqual(tenantSettingsAccess(tenant('ADMIN', TENANT_A), TENANT_A), full);
  assert.deepEqual(tenantSettingsAccess(tenant('OPERATOR', TENANT_A), TENANT_A), { read: true, write: false });
  assert.deepEqual(tenantSettingsAccess(tenant('VIEWER', TENANT_A), TENANT_A), { read: true, write: false });
  // 고객사 ADMIN이어도 다른 고객사는 아니다 — ADMIN 역할은 플랫폼 권한이 아니다.
  assert.deepEqual(tenantSettingsAccess(tenant('ADMIN', TENANT_A), TENANT_B), none);
  // 플랫폼 호환 역할 ADMIN · tenant_id null이어도 등급 · 배정이 없으면 아니다.
  assert.deepEqual(
    tenantSettingsAccess({ account_type: 'PLATFORM', role: 'ADMIN', platform_role: null, assigned_tenant_ids: [], tenant_id: null }, TENANT_A),
    none,
  );
  assert.deepEqual(tenantSettingsAccess(null, TENANT_A), none);
});

test('플랫폼 여부는 account_type으로만 가른다 — 고객사 ADMIN은 플랫폼이 아니다', () => {
  assert.equal(isPlatform({ account_type: 'PLATFORM' }), true);
  assert.equal(isPlatform({ account_type: 'TENANT' }), false);
  assert.equal(isPlatform(null), false);
});

test('고객사 계정은 역할로 — ADMIN · OPERATOR만 조치할 수 있다', () => {
  assert.equal(canOperate(tenant('ADMIN')), true);
  assert.equal(canOperate(tenant('OPERATOR')), true);
  assert.equal(canOperate(tenant('VIEWER')), false);
});

test('플랫폼 계정은 호환 역할 ADMIN이 아니라 등급 · 배정으로 조치 자격을 판정한다', () => {
  assert.equal(canOperate(central), true);
  assert.equal(canOperate(manager(TENANT_A)), true);
  assert.equal(canOperate(unassigned), false);
});

test('계정을 아직 모르면 조치할 수 없다', () => {
  assert.equal(canOperate(null), false);
  assert.equal(canOperate(undefined), false);
});

test('막는 이유 — 조회 전용 · 배정 없음 · 계정 미확인을 다른 문구로 말한다', () => {
  assert.equal(operateBlockedReason(tenant('ADMIN')), null);
  assert.equal(operateBlockedReason(central), null);
  assert.equal(operateBlockedReason(manager(TENANT_A)), null);
  assert.equal(operateBlockedReason(tenant('VIEWER')), VIEWER_ACTION_BLOCKED);
  assert.equal(VIEWER_ACTION_BLOCKED, '조회 전용 계정은 조치할 수 없습니다.');
  // 배정 없는 담당자에게 "조회 전용 계정"이라고 말하지 않는다.
  assert.equal(operateBlockedReason(unassigned), UNASSIGNED_ACTION_BLOCKED);
  assert.notEqual(UNASSIGNED_ACTION_BLOCKED, VIEWER_ACTION_BLOCKED);
  const pending = operateBlockedReason(null);
  assert.ok(pending !== null && pending !== VIEWER_ACTION_BLOCKED && pending !== UNASSIGNED_ACTION_BLOCKED);
});

test('서버 403 문구는 역할과 담당 범위를 함께 말한다 — 조회 전용으로 단정하지 않는다', () => {
  assert.notEqual(ACTION_FORBIDDEN, VIEWER_ACTION_BLOCKED);
  assert.match(ACTION_FORBIDDEN, /담당 고객/);
});

test('플랫폼 상태: 중앙 관리계정만 본다(서버 require_central_admin과 같다)', () => {
  assert.equal(canViewPlatformStatus(central), true);
  // 담당 고객사가 있는 관리자 직원계정도 서버가 403을 주므로 부르지 않는다
  assert.equal(canViewPlatformStatus(manager(TENANT_A)), false);
  assert.equal(canViewPlatformStatus(unassigned), false);
  assert.equal(canViewPlatformStatus(tenant('ADMIN')), false);
  assert.equal(canViewPlatformStatus(tenant('OPERATOR')), false);
  assert.equal(canViewPlatformStatus(null), false);
});

test('활동 로그: 중앙 관리계정 · 관리자 직원계정(배정 없어도)만 본다(서버 require_tenant_management와 같다)', () => {
  assert.equal(canViewPlatformEvents(central), true);
  assert.equal(canViewPlatformEvents(manager(TENANT_A)), true);
  // 서버가 등급만 보고 본인 행을 준다
  assert.equal(canViewPlatformEvents(unassigned), true);
  // 등급 없는 플랫폼 계정 · 고객사 계정은 403이고 그 403도 활동 로그에 남으므로 부르지 않는다
  assert.equal(canViewPlatformEvents({ ...central, platform_role: null }), false);
  assert.equal(canViewPlatformEvents(tenant('ADMIN')), false);
  assert.equal(canViewPlatformEvents(null), false);
});

test('근거 내려받기는 역할이 아니라 EXECUTE_ACTION 권한으로 판정한다 — 권한 없는 OPERATOR도 막는다(#488)', () => {
  assert.equal(evidenceExportBlockedReason({ permissions: ['VIEW', 'EXECUTE_ACTION'] }), null);
  assert.equal(evidenceExportBlockedReason({ permissions: ['VIEW'] }), EVIDENCE_EXPORT_BLOCKED);
  assert.equal(evidenceExportBlockedReason({ permissions: [] }), EVIDENCE_EXPORT_BLOCKED);
  assert.notEqual(evidenceExportBlockedReason(null), null);
});

// ── 기능별 권한(#572 5번): 서버 관문 actions.py · incidents.py `require_permission`, support_access.py `require_inquiry_author` ──

const ALL_FEATURES: PermissionSubject['permissions'] = ['VIEW', 'EXECUTE_ACTION', 'RESOLVE_INCIDENT', 'CREATE_INQUIRY'];
const PLATFORM_FEATURES: PermissionSubject['permissions'] = ['VIEW', 'EXECUTE_ACTION', 'RESOLVE_INCIDENT'];
const withPermissions = <T extends AccessSubject>(user: T, permissions: PermissionSubject['permissions']) => ({
  ...user,
  permissions,
});

test('hasPermission은 /me의 permissions만 본다. 계정을 모르면 없다', () => {
  assert.equal(hasPermission({ permissions: ['VIEW'] }, 'VIEW'), true);
  assert.equal(hasPermission({ permissions: ['VIEW'] }, 'EXECUTE_ACTION'), false);
  assert.equal(hasPermission(null, 'VIEW'), false);
  assert.equal(hasPermission(undefined, 'VIEW'), false);
});

test('조치 실행은 EXECUTE_ACTION, 종료는 RESOLVE_INCIDENT로 따로 막는다. OPERATOR는 받은 것만', () => {
  const operator = (permissions: PermissionSubject['permissions']) => withPermissions(tenant('OPERATOR'), permissions);
  assert.equal(executeBlockedReason(operator(['VIEW', 'EXECUTE_ACTION'])), null);
  assert.equal(resolveBlockedReason(operator(['VIEW', 'EXECUTE_ACTION'])), RESOLVE_INCIDENT_BLOCKED);
  assert.equal(executeBlockedReason(operator(['VIEW', 'RESOLVE_INCIDENT'])), EXECUTE_ACTION_BLOCKED);
  assert.equal(resolveBlockedReason(operator(['VIEW', 'RESOLVE_INCIDENT'])), null);
  assert.equal(executeBlockedReason(operator([])), EXECUTE_ACTION_BLOCKED);
  assert.equal(executeBlockedReason(withPermissions(tenant('ADMIN'), ALL_FEATURES)), null);
  assert.equal(resolveBlockedReason(withPermissions(tenant('ADMIN'), ALL_FEATURES)), null);
});

test('역할 판정이 먼저다: VIEWER · 배정 없음 · 계정 미확인은 기존 문구를 그대로 쓴다', () => {
  assert.equal(executeBlockedReason(withPermissions(tenant('VIEWER'), [])), VIEWER_ACTION_BLOCKED);
  assert.equal(resolveBlockedReason(withPermissions(tenant('VIEWER'), [])), VIEWER_ACTION_BLOCKED);
  // 배정 없는 담당자도 서버 permissions는 플랫폼 셋이지만, 배정 없음으로 막는다.
  assert.equal(executeBlockedReason(withPermissions(unassigned, PLATFORM_FEATURES)), UNASSIGNED_ACTION_BLOCKED);
  assert.equal(executeBlockedReason(withPermissions(central, PLATFORM_FEATURES)), null);
  assert.equal(resolveBlockedReason(withPermissions(manager(TENANT_A), PLATFORM_FEATURES)), null);
  assert.equal(executeBlockedReason(null), operateBlockedReason(null));
});

test('막는 이유 여럿은 같은 문구를 한 번만 잇는다', () => {
  assert.equal(joinBlockedReasons(null, null), null);
  assert.equal(joinBlockedReasons(VIEWER_ACTION_BLOCKED, VIEWER_ACTION_BLOCKED), VIEWER_ACTION_BLOCKED);
  assert.equal(joinBlockedReasons(null, RESOLVE_INCIDENT_BLOCKED), RESOLVE_INCIDENT_BLOCKED);
  assert.equal(
    joinBlockedReasons(EXECUTE_ACTION_BLOCKED, RESOLVE_INCIDENT_BLOCKED),
    `${EXECUTE_ACTION_BLOCKED} ${RESOLVE_INCIDENT_BLOCKED}`,
  );
});

test('문의하기는 CREATE_INQUIRY가 있는 고객사 계정만. 플랫폼 계정은 문의를 등록하지 않는다', () => {
  assert.equal(canCreateInquiry(withPermissions(tenant('ADMIN'), ALL_FEATURES)), true);
  assert.equal(canCreateInquiry(withPermissions(tenant('OPERATOR'), ['CREATE_INQUIRY'])), true);
  assert.equal(canCreateInquiry(withPermissions(tenant('OPERATOR'), ['VIEW'])), false);
  assert.equal(canCreateInquiry(withPermissions(tenant('VIEWER'), [])), false);
  // 플랫폼 계정에 권한 값이 실려 와도 고객사 계정이 아니면 그리지 않는다.
  assert.equal(canCreateInquiry(withPermissions(central, ALL_FEATURES)), false);
  assert.equal(canCreateInquiry(null), false);
});
