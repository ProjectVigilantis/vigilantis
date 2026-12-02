import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  EMPTY_PLATFORM_EVENT_FILTERS,
  PLATFORM_EVENT_ACTIONS,
  PLATFORM_EVENT_CATEGORY_LABELS,
  VIEWER_ADDRESS_SINCE,
  actionLabel,
  actionOptions,
  actorAccountLabel,
  categoryLabel,
  detailRows,
  outcomeLabel,
  plainText,
  platformEventsQuery,
  sourceIpNote,
  targetTypeLabel,
} from './platform-events.ts';
import type { PlatformEventAction, PlatformEventCategory } from '../types/api.ts';

const NOW = Date.parse('2026-12-02T00:00:00Z');

test('모르는 행동 · 분류 · 결과 · 대상 종류는 코드를 그대로 보인다(서버가 행동을 더해도 화면이 깨지지 않는다)', () => {
  assert.equal(actionLabel('AUTH_LOGIN'), '로그인');
  assert.equal(actionLabel('SOMETHING_NEW'), 'SOMETHING_NEW');
  assert.equal(categoryLabel('NEW_CATEGORY'), 'NEW_CATEGORY');
  assert.equal(targetTypeLabel('NEW_TARGET'), 'NEW_TARGET');
  assert.deepEqual(outcomeLabel('PARTIAL'), { label: 'PARTIAL', tone: 'gray' });
  assert.equal(outcomeLabel('DENIED').label, '거절');
  // 객체의 기본 속성 이름이 표기로 새지 않는다
  assert.equal(actionLabel('constructor'), 'constructor');
  assert.equal(actionLabel('toString'), 'toString');
});

test('행동마다 한글 표기가 있고, 행동의 분류는 분류 목록 안에 있다', () => {
  for (const [action, { label, category }] of Object.entries(PLATFORM_EVENT_ACTIONS)) {
    assert.notEqual(label, action, action);
    assert.ok(category in PLATFORM_EVENT_CATEGORY_LABELS, action);
  }
});

test('행동 선택지는 분류로 좁히고, 범위 밖 404는 중앙 관리계정에게만 낸다', () => {
  const access = actionOptions('ACCESS', true);
  assert.deepEqual(access, ['ACCESS_FORBIDDEN', 'ACCESS_OUT_OF_SCOPE']);
  assert.deepEqual(actionOptions('ACCESS', false), ['ACCESS_FORBIDDEN']);
  assert.equal(actionOptions('', false).includes('ACCESS_OUT_OF_SCOPE'), false);
  assert.equal(actionOptions('', true).length, Object.keys(PLATFORM_EVENT_ACTIONS).length);
  for (const category of Object.keys(PLATFORM_EVENT_CATEGORY_LABELS) as PlatformEventCategory[]) {
    for (const action of actionOptions(category, true)) {
      assert.equal(PLATFORM_EVENT_ACTIONS[action as PlatformEventAction].category, category);
    }
  }
});

test('질의는 고른 조건만 싣고, 기간은 지금부터 거꾸로 센 시작 시각이다', () => {
  assert.deepEqual(platformEventsQuery(EMPTY_PLATFORM_EVENT_FILTERS, NOW), { since: '2026-11-25T00:00:00.000Z' });
  assert.deepEqual(platformEventsQuery({ ...EMPTY_PLATFORM_EVENT_FILTERS, days: 0 }, NOW), {});
  assert.deepEqual(
    platformEventsQuery(
      {
        days: 1,
        category: 'AUTH',
        action: 'AUTH_LOGIN',
        outcome: 'DENIED',
        actorKind: 'ANONYMOUS',
        tenantId: 't-1',
        actor: { userId: 'u-1', email: 'a@example.com' },
        target: { type: 'USER', id: 'u-2' },
      },
      NOW,
    ),
    {
      since: '2026-12-01T00:00:00.000Z',
      category: 'AUTH',
      action: 'AUTH_LOGIN',
      outcome: 'DENIED',
      actor_kind: 'ANONYMOUS',
      actor_user_id: 'u-1',
      tenant_id: 't-1',
      target_type: 'USER',
      target_id: 'u-2',
    },
  );
});

test('대상 ID는 대상 종류 없이 나가지 않는다(서버가 422로 거절한다)', () => {
  const query = platformEventsQuery({ ...EMPTY_PLATFORM_EVENT_FILTERS, target: { type: 'TENANT', id: 'x' } }, NOW);
  assert.equal(query.target_type, 'TENANT');
  assert.equal(query.target_id, 'x');
  assert.equal('target_id' in platformEventsQuery(EMPTY_PLATFORM_EVENT_FILTERS, NOW), false);
});

test('받은 값의 마크업은 그대로 두고(React가 글자로 출력), 보이지 않는 글자는 드러낸다', () => {
  const ua = '<script>alert(1)</script> Mozilla/5.0';
  assert.equal(plainText(ua), ua);
  assert.equal(plainText('abc‮gpj.exe'), 'abc\\u202egpj.exe');
  assert.equal(plainText('a\nb\u0000c'), 'a\\u000ab\\u0000c');
  assert.equal(plainText('한글 🙂'), '한글 🙂');
});

test('details는 라벨 · 값 줄로 펴고 모르는 칸도 싣는다', () => {
  assert.deepEqual(detailRows({ reason_code: 'AUTH_FAILED', changed_fields: ['name', 'regions'], before: null, extra: { a: 1 } }), [
    { key: 'reason_code', label: '사유 코드', value: 'AUTH_FAILED' },
    { key: 'changed_fields', label: '바뀐 항목', value: 'name, regions' },
    { key: 'before', label: '변경 전', value: '없음' },
    { key: 'extra', label: 'extra', value: '{"a":1}' },
  ]);
  assert.deepEqual(detailRows({ path: '/api/v1/x‮' }), [{ key: 'path', label: '경로', value: '/api/v1/x\\u202e' }]);
});

test('접속지 경고: 실제 접속지 설정 전 행은 프록시 주소일 수 있고, 권한 거절 행은 화면 서버의 나가는 주소일 수 있다', () => {
  const before = new Date(Date.parse(VIEWER_ADDRESS_SINCE) - 1000).toISOString();
  const after = '2026-11-20T00:19:51Z';
  assert.match(sourceIpNote({ occurred_at: before, category: 'AUTH', source_ip: '10.0.0.1' }) ?? '', /설정 전/);
  // 설정 전이면 분류와 관계없이 설정 전 경고가 먼저다
  assert.match(sourceIpNote({ occurred_at: before, category: 'ACCESS', source_ip: '10.0.0.1' }) ?? '', /설정 전/);
  assert.equal(sourceIpNote({ occurred_at: after, category: 'AUTH', source_ip: '198.51.100.10' }), null);
  assert.match(sourceIpNote({ occurred_at: after, category: 'ACCESS', source_ip: '198.51.100.10' }) ?? '', /나가는 주소/);
  assert.equal(sourceIpNote({ occurred_at: before, category: 'AUTH', source_ip: null }), null);
});

test('사람 행위자의 계정 종류는 기록 시점 값으로 적고, 사람이 아니면 없다', () => {
  const person = { kind: 'USER', user_id: 'u', email: 'e' } as const;
  assert.equal(actorAccountLabel({ ...person, account_type: 'PLATFORM', platform_role: 'CENTRAL_ADMIN' }), '중앙 관리계정');
  assert.equal(actorAccountLabel({ ...person, account_type: 'PLATFORM', platform_role: 'TENANT_MANAGER' }), '관리자 직원계정');
  assert.equal(actorAccountLabel({ ...person, account_type: 'TENANT', platform_role: null }), '고객사 계정');
  assert.equal(
    actorAccountLabel({ kind: 'SYSTEM', user_id: null, email: null, account_type: null, platform_role: null }),
    null,
  );
});
