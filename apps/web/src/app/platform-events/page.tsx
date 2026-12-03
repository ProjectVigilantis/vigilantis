// 플랫폼 활동 로그(#589 E). 고칠 수 없는 통합 기록(GET /api/v1/platform-events)을 걸러 보고 한 행씩 펼친다.
// 고객사 계정의 [로그](app/logs)와 다른 기록이다. 볼 계정은 서버 관문과 같다(roles.ts `canViewPlatformEvents`).
// 그 밖의 계정은 목록을 부르지 않는다. 부르면 403이 활동 로그에 한 행으로 남는다.
// 고객사 목록은 고객사 필터와 이름 표시에만 쓴다. 못 읽어도 화면은 그리고 고객사는 ID로 보인다.

import type { Metadata } from 'next';
import type { ReactNode } from 'react';

import { ErrorState } from '@/components/error-state';
import { PlatformEventsView } from '@/components/platform-events/platform-events-view';
import { orError, orNull, serverApi } from '@/lib/api/server';
import { canViewPlatformEvents, isCentralAdmin } from '@/lib/roles';

export const metadata: Metadata = { title: '활동 로그 · Vigilantis' };

export default async function PlatformEventsPage() {
  const { getMe, getTenants } = await serverApi();
  const me = await orError(getMe());

  let body: ReactNode;
  if (me.value === null) {
    body = <ErrorState error={me.error} />;
  } else if (!canViewPlatformEvents(me.value)) {
    body = <p className="text-foreground-secondary text-[15px]">중앙 관리계정과 관리자 직원계정만 볼 수 있습니다.</p>;
  } else {
    const tenants = await orNull(getTenants());
    body = (
      <PlatformEventsView
        centralAdmin={isCentralAdmin(me.value)}
        tenants={tenants?.tenants.map((t) => ({ id: t.tenant_id, name: t.name })) ?? null}
      />
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <h1 className="text-2xl font-bold tracking-tight">활동 로그</h1>
      {body}
    </div>
  );
}
