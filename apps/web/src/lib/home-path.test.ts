import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  CUSTOMER_HOME,
  PLATFORM_HOME,
  SETTINGS_PATH,
  TENANTS_PATH,
  USERS_PATH,
  businessOpen,
  confirmedAccount,
  homePathFor,
  navPathsFor,
  subscriptionOpen,
  type MenuSubject,
  type SessionView,
} from './home-path.ts';
import type { FeaturePermission } from '../types/api.ts';

// 기존 전역 플랫폼 계정은 중앙 관리자다(배정 목록은 계약상 빈 목록). 고객 담당자는 배정을 명시한다.
// 플랫폼 계정의 `/me.permissions`는 서버 `PLATFORM_PERMISSIONS`(문의 등록 제외 셋)다.
const PLATFORM_PERMISSIONS: FeaturePermission[] = ['VIEW', 'EXECUTE_ACTION', 'RESOLVE_INCIDENT'];
const platform: MenuSubject = {
  account_type: 'PLATFORM',
  role: 'ADMIN',
  platform_role: 'CENTRAL_ADMIN',
  assigned_tenant_ids: [],
  permissions: PLATFORM_PERMISSIONS,
};
const manager = (...assigned: string[]): MenuSubject => ({
  account_type: 'PLATFORM',
  role: 'ADMIN',
  platform_role: 'TENANT_MANAGER',
  assigned_tenant_ids: assigned,
  permissions: PLATFORM_PERMISSIONS,
});
const assignedManager = manager('123e4567-e89b-12d3-a456-426614174000');
const unassignedManager = manager();
// 고객사 계정의 기본 권한: ADMIN 전부, OPERATOR는 기존 계정 이관값(전부), VIEWER 없음(서버 `tenant_permissions`).
const ALL: FeaturePermission[] = ['VIEW', 'EXECUTE_ACTION', 'RESOLVE_INCIDENT', 'CREATE_INQUIRY'];
const tenant = (
  role: 'ADMIN' | 'OPERATOR' | 'VIEWER',
  permissions: FeaturePermission[] = role === 'VIEWER' ? [] : ALL,
): MenuSubject => ({
  account_type: 'TENANT',
  role,
  platform_role: null,
  assigned_tenant_ids: [],
  permissions,
});
const TENANT_ROLES = ['ADMIN', 'OPERATOR', 'VIEWER'] as const;
const UNCONFIRMED: SessionView[] = [{ kind: 'loading' }, { kind: 'unknown' }, { kind: 'anonymous' }];

test('첫 화면 — 플랫폼은 관리자 대시보드, 고객사 계정은 역할과 관계없이 고객사 대시보드', () => {
  assert.equal(homePathFor(platform), PLATFORM_HOME);
  assert.equal(PLATFORM_HOME, '/');
  assert.equal(homePathFor(assignedManager), PLATFORM_HOME);
  // 배정 없는 담당자는 업무 화면이 닫혀 있어 고객 관리로 간다 — 거기서 배정 없음 안내를 본다.
  assert.equal(homePathFor(unassignedManager), TENANTS_PATH);
  // 고객사 ADMIN은 ADMIN 역할이어도 고객 관리로 가지 않는다(역할만으로 플랫폼을 가르지 않는다).
  for (const role of TENANT_ROLES) assert.equal(homePathFor(tenant(role)), CUSTOMER_HOME, role);
});

test('메뉴 — 고객사 계정은 업무 · 설정 · 구독(고객사 중앙계정은 계정 관리도)을 받고, 고객 관리 · 문의함은 받지 않는다', () => {
  // 관리자 메뉴에는 관제가 없다 — 고객사 상세에서 들어간다.
  // 도입 신청함은 중앙 관리자만(서버 `require_central_admin`), 고객 문의함은 플랫폼 계정이 받는다.
  assert.deepEqual(navPathsFor(platform), ['/', '/tenants', '/users', '/signup-requests', '/inquiries', '/platform-events']);
  // 배정된 담당자: 도입 신청함과 계정 관리가 빠진다(`/api/v1/users`는 서버가 막는다 — #572 9번). 각 화면의 데이터는 서버가 담당 고객으로 거른다.
  assert.deepEqual(navPathsFor(assignedManager), ['/', '/tenants', '/inquiries', '/platform-events']);
  // 배정 없는 담당자: 업무 화면 · 사용자 관리 없이 고객 관리(배정 없음 안내)와 문의함만 — 전역 접근처럼 보이지 않는다.
  // 활동 로그는 서버가 등급만 보므로 배정 없는 담당자에게도 연다(본인 행만 온다).
  assert.deepEqual(navPathsFor(unassignedManager), ['/tenants', '/inquiries', '/platform-events']);
  // 고객사 계정에게는 고객사 상세가 없어 관제를 메뉴에 둔다.
  // 고객 설정은 고객사 계정이면 역할과 관계없이 열린다(OPERATOR · VIEWER는 조회만 — 화면과 서버가 판정한다).
  assert.deepEqual(navPathsFor(tenant('ADMIN')), ['/', '/monitoring', '/logs', '/users', SETTINGS_PATH, '/subscription']);
  assert.deepEqual(navPathsFor(tenant('OPERATOR')), ['/', '/monitoring', '/logs', SETTINGS_PATH, '/subscription']);
  // VIEWER는 대시보드 조회만(#572 5번): 관제 · 로그 메뉴가 없다.
  assert.deepEqual(navPathsFor(tenant('VIEWER')), ['/', SETTINGS_PATH, '/subscription']);
});

test('고객사 계정의 관제 · 로그 메뉴는 VIEW 권한으로 연다. 권한 없는 OPERATOR는 대시보드만', () => {
  assert.deepEqual(navPathsFor(tenant('OPERATOR', [])), ['/', SETTINGS_PATH, '/subscription']);
  assert.deepEqual(navPathsFor(tenant('OPERATOR', ['CREATE_INQUIRY'])), ['/', SETTINGS_PATH, '/subscription']);
  assert.deepEqual(navPathsFor(tenant('OPERATOR', ['VIEW'])), ['/', '/monitoring', '/logs', SETTINGS_PATH, '/subscription']);
});

test('고객 설정 메뉴는 고객사 계정만 — 플랫폼 계정은 고객 상세에서 들어가고 전체 고객 설정 메뉴가 없다', () => {
  for (const user of [platform, assignedManager, unassignedManager]) {
    assert.equal(navPathsFor(user).includes(SETTINGS_PATH), false, user.platform_role ?? '');
  }
});

test('자기 구독 화면은 확인된 고객사 계정에만 열린다 — 플랫폼 계정에는 자기 구독이 없다', () => {
  for (const role of TENANT_ROLES) assert.equal(subscriptionOpen(tenant(role)), true, role);
  for (const user of [platform, assignedManager, unassignedManager]) assert.equal(subscriptionOpen(user), false);
  assert.equal(subscriptionOpen(null), false);
});

test('세션 확인 전 · 조회 실패 · 미로그인 — 메뉴를 열지 않고 자산 조회 · 실시간 연결도 열지 않는다', () => {
  for (const session of UNCONFIRMED) {
    const account = confirmedAccount(session);
    assert.equal(account, null, session.kind);
    assert.deepEqual(navPathsFor(account), [], session.kind);
    assert.equal(businessOpen(account), false, session.kind);
  }
});

test('업무 기능(자산 조회 · 실시간 연결)은 고객사 계정과 고객 범위가 있는 확인된 플랫폼 계정에게 열린다 — 사용자 관리 권한과 별개', () => {
  assert.equal(businessOpen(confirmedAccount({ kind: 'user', user: platform })), true);
  assert.equal(businessOpen(confirmedAccount({ kind: 'user', user: assignedManager })), true);
  // 담당 고객이 없는 담당자는 업무 화면 · 실시간 연결이 닫힌다(전역 접근으로 보이지 않는다).
  assert.equal(businessOpen(confirmedAccount({ kind: 'user', user: unassignedManager })), false);
  // 고객사 계정은 역할과 관계없이 열린다(2026-11-03). 받는 데이터 · 이벤트는 서버가 자기 고객사로 거른다.
  for (const role of TENANT_ROLES) {
    assert.equal(businessOpen(confirmedAccount({ kind: 'user', user: tenant(role) })), true, role);
  }
});
