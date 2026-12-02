// 사용자 관리 문구 — `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { VIEWER_ACTION_BLOCKED, type PlatformSubject } from './roles.ts';
import {
  EVENT_LABELS,
  canChangeRow,
  INVITE_RECOVER_NOT_FOUND,
  INVITE_STATE_CONFLICT,
  INVITE_STATE_CONFLICT_PLATFORM,
  INVITE_TENANT_NOT_FOUND,
  INVITE_UNCERTAIN,
  PERMISSIONS_STATE_CONFLICT,
  TENANT_ID_INVALID,
  TENANT_ID_REQUIRED,
  TENANT_NOT_ACTIVE,
  TENANT_NOT_ASSIGNED,
  TENANT_SUSPENDED_BLOCKED,
  USER_ADMIN_FORBIDDEN,
  STAFF_ADMIN_FORBIDDEN,
  STAFF_INVITE_CONFLICT,
  STAFF_RESEND_CONFLICT,
  STAFF_STATE_CONFLICT,
  eventSummary,
  staffAdminErrorMessage,
  formatUserTime,
  inviteRequestFor,
  needsEmptyPermissionConfirm,
  orderPermissions,
  permissionsLabel,
  samePermissions,
  togglePermission,
  userAdminErrorMessage,
  type InviteForm,
  type UserAdminAction,
} from './user-admin.ts';
import type { UserEventItem } from '../types/api.ts';

const ACTIONS: UserAdminAction[] = ['invite', 'resend', 'role', 'permissions', 'status', 'revoke'];

test('403은 "관리할 수 있는 계정만" 문구다 — 조치 화면의 조회 전용 문구가 아니다', () => {
  for (const action of ACTIONS) {
    assert.equal(userAdminErrorMessage(action, 'AUTH_FORBIDDEN'), USER_ADMIN_FORBIDDEN, action);
  }
  assert.notEqual(USER_ADMIN_FORBIDDEN, VIEWER_ACTION_BLOCKED);
  assert.doesNotMatch(USER_ADMIN_FORBIDDEN, /조회 전용/);
  // 플랫폼 계정 전체가 아니라 등급 · 배정을 말한다 — 배정 없는 담당자가 "플랫폼 운영자라 되는데"로 읽지 않게.
  assert.doesNotMatch(USER_ADMIN_FORBIDDEN, /플랫폼 운영자/);
  assert.match(USER_ADMIN_FORBIDDEN, /중앙 관리계정/);
  // 관리자 직원계정은 배정이 있어도 계정 관리 대상이 아니다(서버 #572 9번) — 문구가 그렇다고 말하지 않게.
  assert.doesNotMatch(USER_ADMIN_FORBIDDEN, /관리자 직원계정/);
  assert.match(USER_ADMIN_FORBIDDEN, /고객사 중앙계정/);
});

test('초대 · 재발송의 500 · 네트워크 실패는 메일이 나갔을 수 있다고 말한다', () => {
  for (const action of ['invite', 'resend'] as const) {
    for (const code of ['INTERNAL_ERROR', null] as const) {
      const message = userAdminErrorMessage(action, code);
      assert.equal(message, INVITE_UNCERTAIN);
      assert.match(message, /처리가 완료되지 않았습니다/);
      assert.match(message, /초대 메일이 발송되었을 수 있습니다/);
    }
  }
});

test('그 밖의 조치의 결과 불명 실패는 메일을 말하지 않고 재조회를 안내한다', () => {
  for (const action of ['role', 'status', 'revoke'] as const) {
    const message = userAdminErrorMessage(action, 'INTERNAL_ERROR');
    assert.doesNotMatch(message, /메일/);
    assert.match(message, /새로고침/);
  }
});

test('고객 상태 거절은 고객 사유를 말하고 결과 불명 문구로 접지 않는다', () => {
  assert.equal(userAdminErrorMessage('invite', 'TENANT_NOT_FOUND'), INVITE_TENANT_NOT_FOUND);
  for (const action of ['invite', 'resend'] as const) {
    assert.equal(userAdminErrorMessage(action, 'TENANT_STATE_CONFLICT'), TENANT_NOT_ACTIVE, action);
  }
  for (const action of ACTIONS) {
    assert.equal(userAdminErrorMessage(action, 'TENANT_SUSPENDED'), TENANT_SUSPENDED_BLOCKED, action);
    for (const code of ['TENANT_NOT_FOUND', 'TENANT_STATE_CONFLICT', 'TENANT_SUSPENDED'] as const) {
      assert.doesNotMatch(userAdminErrorMessage(action, code), /발송되었을 수 있습니다/, `${action} ${code}`);
    }
  }
});

test('범위 밖 사용자는 대상 없음과 같은 문구다', () => {
  for (const action of ['resend', 'role', 'status', 'revoke'] as const) {
    assert.match(userAdminErrorMessage(action, 'USER_NOT_FOUND'), /찾을 수 없습니다/, action);
  }
});

const TENANT_UUID = '123e4567-e89b-12d3-a456-426614174000';
const OTHER_TENANT_UUID = '223e4567-e89b-12d3-a456-426614174000';

// 플랫폼 계정은 호환 역할 ADMIN과 무관하게 platform_role과 담당 배정으로만 권한이 갈린다.
// 중앙 관리자의 배정 목록은 계약상 빈 목록이고, 고객 담당자는 배정을 명시한다(모든 고객을 배정하지 않는다).
const CENTRAL: PlatformSubject = { account_type: 'PLATFORM', platform_role: 'CENTRAL_ADMIN', assigned_tenant_ids: [] };
const MANAGER: PlatformSubject = {
  account_type: 'PLATFORM',
  platform_role: 'TENANT_MANAGER',
  assigned_tenant_ids: [TENANT_UUID],
};
const UNASSIGNED: PlatformSubject = { account_type: 'PLATFORM', platform_role: 'TENANT_MANAGER', assigned_tenant_ids: [] };
const TENANT: PlatformSubject = { account_type: 'TENANT', platform_role: null, assigned_tenant_ids: [] };
const form = (over: Partial<InviteForm> = {}): InviteForm => ({
  email: ' a@b.c ',
  role: 'OPERATOR',
  recoverExisting: false,
  tenantId: '',
  ...over,
});

test('초대 본문 — 플랫폼은 고객 ID를 반드시 싣는다', () => {
  const platform = CENTRAL;
  assert.deepEqual(inviteRequestFor(platform, form({ tenantId: ` ${TENANT_UUID.toUpperCase()} ` })), {
    ok: true,
    // 이메일은 다듬지 않는다. 고객 ID는 앞뒤 공백만 지우고 대소문자는 서버에 맡긴다.
    request: { email: ' a@b.c ', role: 'OPERATOR', recover_existing: false, tenant_id: TENANT_UUID.toUpperCase() },
  });
  assert.deepEqual(inviteRequestFor(platform, form({ tenantId: '  ' })), { ok: false, error: TENANT_ID_REQUIRED });
  for (const bad of ['tenant-a', TENANT_UUID.replaceAll('-', ''), `${TENANT_UUID}0`, `{${TENANT_UUID}}`]) {
    assert.deepEqual(inviteRequestFor(platform, form({ tenantId: bad })), { ok: false, error: TENANT_ID_INVALID }, bad);
  }
});

test('초대 본문 — 고객 범위가 있는 플랫폼 계정의 기존 계정 연결 선택은 그대로 싣는다', () => {
  for (const inviter of [CENTRAL, MANAGER]) {
    const result = inviteRequestFor(inviter, form({ tenantId: TENANT_UUID, recoverExisting: true }));
    assert.deepEqual(
      result,
      { ok: true, request: { email: ' a@b.c ', role: 'OPERATOR', recover_existing: true, tenant_id: TENANT_UUID } },
      String(inviter.platform_role),
    );
  }
});

test('초대 본문 — 고객 담당자는 담당 고객에만 보낸다(배정 밖 · 배정 없음은 보내지 않는다)', () => {
  // 중앙 관리자는 배정 목록과 무관하게 어떤 고객이든 보낸다.
  assert.equal(inviteRequestFor(CENTRAL, form({ tenantId: OTHER_TENANT_UUID })).ok, true);
  // UUID 표기의 대소문자는 같은 고객이다 — 입력은 다듬지 않고 그대로 싣는다.
  assert.deepEqual(inviteRequestFor(MANAGER, form({ tenantId: TENANT_UUID.toUpperCase() })), {
    ok: true,
    request: { email: ' a@b.c ', role: 'OPERATOR', recover_existing: false, tenant_id: TENANT_UUID.toUpperCase() },
  });
  for (const recoverExisting of [false, true]) {
    assert.deepEqual(
      inviteRequestFor(MANAGER, form({ tenantId: OTHER_TENANT_UUID, recoverExisting })),
      { ok: false, error: TENANT_NOT_ASSIGNED },
    );
    assert.deepEqual(
      inviteRequestFor(UNASSIGNED, form({ tenantId: TENANT_UUID, recoverExisting })),
      { ok: false, error: TENANT_NOT_ASSIGNED },
    );
  }
});

test('초대 본문 — 고객사 ADMIN은 일반 초대만 보낸다(tenant_id 없음 · 복구 선택이 와도 false)', () => {
  for (const recoverExisting of [false, true]) {
    const result = inviteRequestFor(TENANT, form({ tenantId: TENANT_UUID, recoverExisting }));
    assert.deepEqual(result, { ok: true, request: { email: ' a@b.c ', role: 'OPERATOR', recover_existing: false } });
  }
});

test('대상 없음 · 상태 충돌', () => {
  assert.match(userAdminErrorMessage('role', 'USER_NOT_FOUND'), /찾을 수 없습니다/);
  assert.match(userAdminErrorMessage('status', 'USER_STATE_CONFLICT'), /마지막 직원 관리 권한자/);
  for (const action of ['resend', 'role', 'status', 'revoke'] as const) {
    for (const actor of [CENTRAL, MANAGER, UNASSIGNED, TENANT, null]) {
      assert.doesNotMatch(userAdminErrorMessage(action, 'USER_STATE_CONFLICT', actor), /복구/, action);
    }
  }
});

test('기존 계정 연결(복구) 안내는 고객 범위가 있는 플랫폼 계정의 초대에만 붙는다', () => {
  // 중앙 관리자 · 배정된 고객 담당자: 초대 404는 복구 연결 대상(기존 인증 계정)이 없다는 뜻이고, 409는 복구로 다시
  // 시도할 수 있다고 안내한다.
  for (const actor of [CENTRAL, MANAGER]) {
    const label = String(actor.platform_role);
    assert.equal(userAdminErrorMessage('invite', 'USER_NOT_FOUND', actor), INVITE_RECOVER_NOT_FOUND, label);
    assert.equal(userAdminErrorMessage('invite', 'USER_STATE_CONFLICT', actor), INVITE_STATE_CONFLICT_PLATFORM, label);
  }
  assert.match(INVITE_STATE_CONFLICT_PLATFORM, /이미 초대된 이메일/);
  assert.match(INVITE_STATE_CONFLICT_PLATFORM, /기존 인증 계정을 연결 \(복구\)/);

  // 배정 없는 고객 담당자 · 고객사 ADMIN(또는 계정 미상): 같은 거절 사유만 말하고 복구를 권하지 않는다.
  for (const actor of [UNASSIGNED, TENANT, null]) {
    const label = actor === null ? 'null' : `${actor.account_type}:${actor.platform_role}`;
    const conflict = userAdminErrorMessage('invite', 'USER_STATE_CONFLICT', actor);
    assert.equal(conflict, INVITE_STATE_CONFLICT, label);
    assert.match(conflict, /이미 초대된 이메일/);
    const notFound = userAdminErrorMessage('invite', 'USER_NOT_FOUND', actor);
    assert.notEqual(notFound, INVITE_RECOVER_NOT_FOUND, label);
    for (const message of [conflict, notFound]) assert.doesNotMatch(message, /복구|기존 (인증 )?계정/, label);
  }
  // 복구를 보내 서버가 막은 경우(403)도 일반 관리자 거절 문구다.
  for (const actor of [UNASSIGNED, TENANT]) {
    assert.equal(userAdminErrorMessage('invite', 'AUTH_FORBIDDEN', actor), USER_ADMIN_FORBIDDEN);
  }
});

test('역할 · 상태 변경은 세션 확인 후 다른 사용자 행에서만 가능하다', () => {
  assert.equal(canChangeRow('u2', 'u1'), true);
  assert.equal(canChangeRow('u1', 'u1'), false);
  assert.equal(canChangeRow('u1', null), false);
  assert.equal(canChangeRow('u2', null), false);
});

test('사용자 관리 시각은 KST 24시간제 고정 문자열이다 — 오전/AM 표기가 없다', () => {
  // 01:39:51Z = KST 10:39:51. 오후 · 날짜 넘김 · 연 넘김 · 초 이하 버림.
  assert.equal(formatUserTime('2026-10-21T01:39:51Z'), '2026-10-21 10:39:51 KST');
  assert.equal(formatUserTime('2026-10-21T05:00:00Z'), '2026-10-21 14:00:00 KST');
  assert.equal(formatUserTime('2026-10-21T15:00:00Z'), '2026-10-22 00:00:00 KST');
  assert.equal(formatUserTime('2026-12-31T16:05:09.999Z'), '2027-01-01 01:05:09 KST');
  assert.equal(formatUserTime('2026-10-21T10:39:51+09:00'), '2026-10-21 10:39:51 KST');
  assert.doesNotMatch(formatUserTime('2026-10-21T05:00:00Z'), /AM|PM|오전|오후/);
});

const event = (overrides: Partial<UserEventItem>): UserEventItem => ({
  event_id: 'e1',
  actor_user_id: 'a1',
  target_user_id: 't1',
  action: 'INVITE_RESENT',
  before_state: {},
  after_state: {},
  occurred_at: '2026-10-20T00:00:00Z',
  ...overrides,
});

test('이력 한 줄 요약', () => {
  assert.equal(
    eventSummary(event({ action: 'ROLE_CHANGED', before_state: { role: 'VIEWER' }, after_state: { role: 'ADMIN' } })),
    '조회 전용 → 직원 관리',
  );
  assert.equal(
    eventSummary(
      event({ action: 'STATUS_CHANGED', before_state: { status: 'ACTIVE' }, after_state: { status: 'DISABLED' } }),
    ),
    '활성 → 비활성',
  );
  assert.equal(eventSummary(event({ action: 'SESSIONS_REVOKED', after_state: { revoked_session_count: 2 } })), '2개 종료');
  assert.equal(eventSummary(event({ action: 'SESSIONS_REVOKED', after_state: {} })), '');
  assert.equal(eventSummary(event({ action: 'USER_INVITED', after_state: { role: 'OPERATOR' } })), '조치');
  assert.equal(
    eventSummary(event({ action: 'USER_INVITED', after_state: { role: 'OPERATOR', recover_existing: true } })),
    '조치 · 기존 계정 연결',
  );
  assert.equal(eventSummary(event({ action: 'INVITE_RESENT' })), '');
  assert.equal(
    eventSummary(
      event({
        action: 'PLATFORM_ROLE_CHANGED',
        before_state: { platform_role: 'TENANT_MANAGER' },
        after_state: { platform_role: 'CENTRAL_ADMIN' },
      }),
    ),
    '관리자 직원계정 → 중앙 관리계정',
  );
  assert.equal(eventSummary(event({ action: 'PLATFORM_ROLE_CHANGED', before_state: {}, after_state: {} })), '- → -');
  // 담당 고객 배정 변경은 개수만 보인다 — 고객 ID를 이력 한 줄에 나열하지 않는다.
  const assignment = event({
    action: 'TENANT_ASSIGNMENTS_CHANGED',
    before_state: { tenant_ids: [] },
    after_state: { tenant_ids: [TENANT_UUID, OTHER_TENANT_UUID] },
  });
  assert.equal(EVENT_LABELS[assignment.action], '담당 고객사 변경');
  assert.equal(eventSummary(assignment), '0곳 → 2곳');
  assert.doesNotMatch(eventSummary(assignment), /123e4567|223e4567/);
  assert.equal(
    eventSummary(event({ action: 'TENANT_ASSIGNMENTS_CHANGED', before_state: { tenant_ids: null }, after_state: {} })),
    '- → -',
  );
  assert.equal(eventSummary(event({ action: 'ROLE_CHANGED', before_state: { role: null }, after_state: {} })), '- → -');
});

test('직원 관리 403은 중앙 관리계정만 된다고 말한다(고객사 중앙계정을 말하지 않는다)', () => {
  for (const action of ACTIONS) {
    assert.equal(staffAdminErrorMessage(action, 'AUTH_FORBIDDEN'), STAFF_ADMIN_FORBIDDEN, action);
  }
  assert.doesNotMatch(STAFF_ADMIN_FORBIDDEN, /고객사 중앙계정/);
});

test('직원 관리 409는 조치마다 뜻이 다르다: 초대에 기존 계정 연결(복구)을 안내하지 않는다', () => {
  assert.equal(staffAdminErrorMessage('invite', 'USER_STATE_CONFLICT'), STAFF_INVITE_CONFLICT);
  assert.equal(staffAdminErrorMessage('resend', 'USER_STATE_CONFLICT'), STAFF_RESEND_CONFLICT);
  assert.equal(staffAdminErrorMessage('role', 'USER_STATE_CONFLICT'), STAFF_STATE_CONFLICT);
  assert.equal(staffAdminErrorMessage('status', 'USER_STATE_CONFLICT'), STAFF_STATE_CONFLICT);
  assert.doesNotMatch(STAFF_INVITE_CONFLICT, /복구/);
  assert.match(STAFF_STATE_CONFLICT, /마지막 활성 중앙 관리계정/);
});

test('직원 관리의 그 밖의 실패는 사용자 관리 문구와 같다(초대 결과 불명은 메일이 나갔을 수 있다)', () => {
  assert.equal(staffAdminErrorMessage('invite', null), INVITE_UNCERTAIN);
  assert.equal(staffAdminErrorMessage('resend', 'INTERNAL_ERROR'), INVITE_UNCERTAIN);
  assert.equal(staffAdminErrorMessage('role', 'USER_NOT_FOUND'), userAdminErrorMessage('role', 'USER_NOT_FOUND'));
});

// ── 기능별 권한(#572 5번): 서버 계약 packages/schemas/api/users.py `UserPermissionsRequest` · `UserInviteRequest` ──

test('기능 권한은 서버 열거 순서로 정렬하고 중복을 지운다', () => {
  assert.deepEqual(orderPermissions(['CREATE_INQUIRY', 'VIEW', 'VIEW']), ['VIEW', 'CREATE_INQUIRY']);
  assert.deepEqual(orderPermissions([]), []);
});

test('실행 · 종료를 켜면 VIEW도 켜고, VIEW를 끄면 실행 · 종료도 끈다(서버 422를 미리 피한다)', () => {
  assert.deepEqual(togglePermission([], 'EXECUTE_ACTION', true), ['VIEW', 'EXECUTE_ACTION']);
  assert.deepEqual(togglePermission([], 'RESOLVE_INCIDENT', true), ['VIEW', 'RESOLVE_INCIDENT']);
  assert.deepEqual(togglePermission([], 'CREATE_INQUIRY', true), ['CREATE_INQUIRY']);
  assert.deepEqual(
    togglePermission(['VIEW', 'EXECUTE_ACTION', 'RESOLVE_INCIDENT', 'CREATE_INQUIRY'], 'VIEW', false),
    ['CREATE_INQUIRY'],
  );
  // 실행만 거두면 VIEW는 남는다.
  assert.deepEqual(togglePermission(['VIEW', 'EXECUTE_ACTION'], 'EXECUTE_ACTION', false), ['VIEW']);
});

test('같은 목록이면 저장을 막는다(서버 409). 순서는 보지 않는다', () => {
  assert.equal(samePermissions(['CREATE_INQUIRY', 'VIEW'], ['VIEW', 'CREATE_INQUIRY']), true);
  assert.equal(samePermissions([], []), true);
  assert.equal(samePermissions(['VIEW'], ['VIEW', 'EXECUTE_ACTION']), false);
});

test('목록 칸은 기능 권한 이름을 잇고, 없으면 없다고 쓴다', () => {
  assert.equal(permissionsLabel(['EXECUTE_ACTION', 'VIEW']), '관제 · 로그 조회, 조치 실행');
  assert.equal(permissionsLabel([]), '기능 권한 없음');
});

test('권한 없는 OPERATOR 초대만 확인을 한 번 더 받는다', () => {
  assert.equal(needsEmptyPermissionConfirm('OPERATOR', []), true);
  assert.equal(needsEmptyPermissionConfirm('OPERATOR', ['VIEW']), false);
  assert.equal(needsEmptyPermissionConfirm('VIEWER', []), false);
  assert.equal(needsEmptyPermissionConfirm('ADMIN', []), false);
});

test('기능 권한 409는 역할 · 권한이 바뀌었다고 말한다. 초대 · 마지막 관리자 문구가 아니다', () => {
  assert.equal(userAdminErrorMessage('permissions', 'USER_STATE_CONFLICT'), PERMISSIONS_STATE_CONFLICT);
  assert.doesNotMatch(PERMISSIONS_STATE_CONFLICT, /마지막 직원 관리 권한자|초대/);
});

test('초대 본문: OPERATOR만 기능 권한을 싣고(정렬), 빈 목록과 다른 역할은 싣지 않는다', () => {
  assert.deepEqual(inviteRequestFor(TENANT, form({ permissions: ['EXECUTE_ACTION', 'VIEW'] })), {
    ok: true,
    request: { email: ' a@b.c ', role: 'OPERATOR', recover_existing: false, permissions: ['VIEW', 'EXECUTE_ACTION'] },
  });
  assert.deepEqual(inviteRequestFor(TENANT, form({ permissions: [] })), {
    ok: true,
    request: { email: ' a@b.c ', role: 'OPERATOR', recover_existing: false },
  });
  // 역할을 바꾼 뒤 남은 선택은 버린다(서버는 OPERATOR 밖의 permissions를 422로 거절한다).
  assert.deepEqual(inviteRequestFor(TENANT, form({ role: 'VIEWER', permissions: ['VIEW'] })), {
    ok: true,
    request: { email: ' a@b.c ', role: 'VIEWER', recover_existing: false },
  });
  assert.deepEqual(inviteRequestFor(CENTRAL, form({ tenantId: TENANT_UUID, permissions: ['CREATE_INQUIRY'] })), {
    ok: true,
    request: {
      email: ' a@b.c ',
      role: 'OPERATOR',
      recover_existing: false,
      permissions: ['CREATE_INQUIRY'],
      tenant_id: TENANT_UUID,
    },
  });
});
