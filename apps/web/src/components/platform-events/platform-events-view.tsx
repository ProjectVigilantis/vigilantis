'use client';

// 활동 로그 목록(app/platform-events). 조건을 바꾸면 첫 쪽을 다시 읽고, [더 보기]는 같은 조건에 다음 커서를 붙여 이어 읽는다.
// 받은 값(브라우저 정보 · 경로 · details)은 React 글자로만 출력하고 보이지 않는 글자는 드러낸다(lib/platform-events.ts `plainText`).
// 요청 ID로 행을 묶거나 거르지 않는다. 클라이언트가 정할 수 있는 값이다.

import Link from 'next/link';
import { Fragment, useEffect, useState, type ReactNode } from 'react';

import { EmptyState } from '@/components/empty-state';
import { ErrorState } from '@/components/error-state';
import { FilterSelect } from '@/components/filter-select';
import { RangeToggle } from '@/components/range-toggle';
import { EnumBadge } from '@/components/status-badge';
import { getPlatformEvents } from '@/lib/api/client';
import { TENANTS_PATH } from '@/lib/home-path';
import {
  EMPTY_PLATFORM_EVENT_FILTERS,
  PLATFORM_ACTOR_KIND_LABELS,
  PLATFORM_EVENT_ACTIONS,
  PLATFORM_EVENT_CATEGORY_LABELS,
  PLATFORM_EVENT_OUTCOME_LABELS,
  REQUEST_ID_NOTE,
  actionLabel,
  actionOptions,
  actorAccountLabel,
  actorKindLabel,
  categoryLabel,
  detailRows,
  outcomeLabel,
  plainText,
  platformEventsQuery,
  sourceIpNote,
  targetTypeLabel,
  type PlatformEventFilters,
} from '@/lib/platform-events';
import { formatKst } from '@/lib/utils';
import type {
  PlatformActorKind,
  PlatformEventCategory,
  PlatformEventItem,
  PlatformEventOutcome,
  PlatformEventsQuery,
} from '@/types/api';

const PERIODS: readonly { value: number; label: string }[] = [
  { value: 1, label: '하루' },
  { value: 7, label: '일주일' },
  { value: 30, label: '한 달' },
  { value: 0, label: '전체' },
];

const ALL = { value: '', label: '전체' };
const TEXT_BUTTON =
  'text-foreground-secondary hover:text-foreground focus-visible:ring-ring rounded-sm text-sm font-semibold transition-colors focus-visible:ring-2 focus-visible:outline-none';

type Result =
  | { query: PlatformEventsQuery; kind: 'ready'; items: PlatformEventItem[]; nextCursor: string | null }
  | { query: PlatformEventsQuery; kind: 'failed'; error: unknown };

export function PlatformEventsView({
  centralAdmin,
  tenants,
}: {
  centralAdmin: boolean;
  /** 고객사 필터 · 이름 표시용. 조회 실패면 null(고객사 필터를 빼고 ID로 보인다). */
  tenants: { id: string; name: string }[] | null;
}) {
  // 기간의 시작 시각은 조건을 정할 때 한 번 계산한다. 다음 쪽은 같은 질의에 커서만 붙인다.
  const [request, setRequest] = useState(() => ({
    filters: EMPTY_PLATFORM_EVENT_FILTERS,
    query: platformEventsQuery(EMPTY_PLATFORM_EVENT_FILTERS, Date.now()),
  }));
  const [result, setResult] = useState<Result | null>(null);
  const [more, setMore] = useState<'idle' | 'loading' | 'failed'>('idle');
  const [openId, setOpenId] = useState<string | null>(null);
  const { filters } = request;

  useEffect(() => {
    let alive = true;
    const { query } = request;
    getPlatformEvents(query).then(
      (res) => {
        if (alive) setResult({ query, kind: 'ready', items: res.items, nextCursor: res.next_cursor });
      },
      (error: unknown) => {
        if (alive) setResult({ query, kind: 'failed', error });
      },
    );
    return () => {
      alive = false;
    };
  }, [request]);

  const current = result !== null && result.query === request.query ? result : null;
  const tenantNames = new Map((tenants ?? []).map((t) => [t.id.toLowerCase(), t.name]));
  const tenantName = (id: string) => tenantNames.get(id.toLowerCase()) ?? null;

  const apply = (patch: Partial<PlatformEventFilters>) => {
    const next = { ...filters, ...patch };
    setRequest({ filters: next, query: platformEventsQuery(next, Date.now()) });
    setMore('idle');
    setOpenId(null);
  };

  const loadMore = async () => {
    if (current?.kind !== 'ready' || current.nextCursor === null) return;
    const { query, nextCursor } = current;
    setMore('loading');
    try {
      const res = await getPlatformEvents({ ...query, cursor: nextCursor });
      setResult((r) =>
        r !== null && r.kind === 'ready' && r.query === query
          ? { ...r, items: [...r.items, ...res.items], nextCursor: res.next_cursor }
          : r,
      );
      setMore('idle');
    } catch {
      setMore('failed');
    }
  };

  const actions = actionOptions(filters.category, centralAdmin);

  return (
    <section aria-label="활동 로그" className="bg-card ring-foreground/10 flex flex-col gap-4 rounded-xl p-4 ring-1 sm:p-6">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <RangeToggle options={PERIODS} value={filters.days} onChange={(days) => apply({ days })} />
        <FilterSelect
          label="분류"
          value={filters.category}
          options={[ALL, ...Object.entries(PLATFORM_EVENT_CATEGORY_LABELS).map(([value, label]) => ({ value, label }))]}
          onChange={(v) => {
            const category = v as PlatformEventCategory | '';
            const keep = filters.action !== '' && (category === '' || PLATFORM_EVENT_ACTIONS[filters.action].category === category);
            apply({ category, action: keep ? filters.action : '' });
          }}
        />
        <FilterSelect
          label="행동"
          value={filters.action}
          options={[ALL, ...actions.map((a) => ({ value: a, label: PLATFORM_EVENT_ACTIONS[a].label }))]}
          onChange={(v) => apply({ action: v === '' ? '' : (v as PlatformEventFilters['action']) })}
        />
        <FilterSelect
          label="결과"
          value={filters.outcome}
          options={[ALL, ...Object.entries(PLATFORM_EVENT_OUTCOME_LABELS).map(([value, e]) => ({ value, label: e.label }))]}
          onChange={(v) => apply({ outcome: v as PlatformEventOutcome | '' })}
        />
        <FilterSelect
          label="행위자"
          value={filters.actorKind}
          options={[ALL, ...Object.entries(PLATFORM_ACTOR_KIND_LABELS).map(([value, label]) => ({ value, label }))]}
          onChange={(v) => apply({ actorKind: v as PlatformActorKind | '' })}
        />
        {tenants !== null ? (
          <FilterSelect
            label="고객사"
            value={filters.tenantId}
            options={[
              ALL,
              ...[...tenants].sort((a, b) => a.name.localeCompare(b.name, 'ko')).map((t) => ({ value: t.id, label: t.name })),
            ]}
            onChange={(tenantId) => apply({ tenantId })}
          />
        ) : null}
      </div>

      {filters.actor !== null || filters.target !== null || (filters.tenantId !== '' && tenants === null) ? (
        <div className="flex flex-wrap gap-2 text-[13px]">
          {filters.actor !== null ? (
            <ClearChip label={`행위자: ${filters.actor.email}`} onClear={() => apply({ actor: null })} />
          ) : null}
          {filters.tenantId !== '' && tenants === null ? (
            <ClearChip label={`고객사: ${filters.tenantId}`} onClear={() => apply({ tenantId: '' })} />
          ) : null}
          {filters.target !== null ? (
            <ClearChip
              label={`대상: ${targetTypeLabel(filters.target.type)} ${
                (filters.target.type === 'TENANT' ? tenantName(filters.target.id) : null) ?? filters.target.id
              }`}
              onClear={() => apply({ target: null })}
            />
          ) : null}
        </div>
      ) : null}

      {!centralAdmin ? <p className="text-muted-foreground text-xs">담당 고객사의 기록과 본인 기록만 보입니다.</p> : null}

      {current === null ? (
        <div aria-busy className="bg-muted/50 h-64 animate-pulse rounded-md" />
      ) : current.kind === 'failed' ? (
        <ErrorState error={current.error} variant="inline" />
      ) : current.items.length === 0 ? (
        <EmptyState message="조건에 맞는 기록이 없습니다." />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[880px] text-[13px]">
            <caption className="sr-only">활동 로그(최근 것부터)</caption>
            <thead className="text-muted-foreground border-b text-left text-xs">
              <tr>
                <th className="py-2 pr-4 font-semibold">시각(KST)</th>
                <th className="py-2 pr-4 font-semibold">행동</th>
                <th className="py-2 pr-4 font-semibold">결과</th>
                <th className="py-2 pr-4 font-semibold">행위자</th>
                <th className="py-2 pr-4 font-semibold">고객사</th>
                <th className="py-2 font-semibold">대상</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {current.items.map((item) => {
                const open = openId === item.event_id;
                return (
                  <Fragment key={item.event_id}>
                    <tr className="align-top">
                      <td className="py-2 pr-4 font-mono text-xs whitespace-nowrap tabular-nums">
                        {formatKst(item.occurred_at, '24h')}
                      </td>
                      <td className="py-2 pr-4">
                        <button
                          type="button"
                          aria-expanded={open}
                          aria-controls={`event-${item.event_id}`}
                          onClick={() => setOpenId(open ? null : item.event_id)}
                          className="hover:text-foreground focus-visible:ring-ring rounded-sm text-left font-semibold focus-visible:ring-2 focus-visible:outline-none"
                        >
                          {actionLabel(item.action)}
                        </button>
                        <span className="text-muted-foreground block text-xs">{categoryLabel(item.category)}</span>
                      </td>
                      <td className="py-2 pr-4 whitespace-nowrap">
                        <EnumBadge entry={outcomeLabel(item.outcome)} />
                      </td>
                      <td className="py-2 pr-4 break-all">
                        {item.actor.kind === 'USER' ? item.actor.email : actorKindLabel(item.actor.kind)}
                        {actorAccountLabel(item.actor) !== null ? (
                          <span className="text-muted-foreground block text-xs">{actorAccountLabel(item.actor)}</span>
                        ) : null}
                      </td>
                      <td className="py-2 pr-4 break-all">
                        {item.tenant_id === null ? '-' : <TenantRef id={item.tenant_id} name={tenantName(item.tenant_id)} />}
                      </td>
                      <td className="py-2 break-all">
                        {item.target === null ? '-' : <TargetRef item={item} tenantName={tenantName} />}
                      </td>
                    </tr>
                    {open ? (
                      <tr id={`event-${item.event_id}`}>
                        <td colSpan={6} className="bg-muted/30 px-3 py-3">
                          <EventDetail
                            item={item}
                            tenantName={tenantName}
                            onActor={(actor) => apply({ actor })}
                            onTenant={(tenantId) => apply({ tenantId })}
                            onTarget={(target) => apply({ target })}
                          />
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
          <div className="mt-3 flex flex-wrap items-center gap-3 text-sm">
            <span className="text-muted-foreground tabular-nums">{current.items.length}건</span>
            {current.nextCursor !== null ? (
              <button type="button" onClick={() => void loadMore()} disabled={more === 'loading'} className={TEXT_BUTTON}>
                {more === 'loading' ? '불러오는 중…' : '더 보기'}
              </button>
            ) : null}
            {more === 'failed' ? <span className="text-destructive">다음 기록을 불러오지 못했습니다.</span> : null}
          </div>
        </div>
      )}
    </section>
  );
}

function ClearChip({ label, onClear }: { label: string; onClear: () => void }) {
  return (
    <span className="bg-muted inline-flex items-center gap-1.5 rounded-md px-2 py-1">
      <span className="break-all">{label}</span>
      <button type="button" onClick={onClear} aria-label={`${label} 조건 지우기`} className={TEXT_BUTTON}>
        ✕
      </button>
    </span>
  );
}

function TenantRef({ id, name }: { id: string; name: string | null }) {
  if (name === null) return <span className="font-mono text-xs">{id}</span>;
  return (
    <Link href={`${TENANTS_PATH}/${encodeURIComponent(id)}`} className="text-link hover:underline">
      {name}
    </Link>
  );
}

function TargetRef({ item, tenantName }: { item: PlatformEventItem; tenantName: (id: string) => string | null }) {
  const target = item.target;
  if (target === null) return null;
  const label = targetTypeLabel(target.type);
  if (target.type === 'TENANT') {
    return (
      <>
        <span className="text-muted-foreground mr-1 text-xs">{label}</span>
        <TenantRef id={target.id} name={tenantName(target.id)} />
      </>
    );
  }
  return (
    <>
      <span className="text-muted-foreground mr-1 text-xs">{label}</span>
      {target.type === 'INCIDENT' ? (
        <Link href={`/incidents/${encodeURIComponent(target.id)}`} className="text-link font-mono text-xs hover:underline">
          {target.id}
        </Link>
      ) : (
        <span className="font-mono text-xs">{target.id}</span>
      )}
    </>
  );
}

function Field({ label, children, note }: { label: string; children: ReactNode; note?: string | null }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="break-all">
        {children}
        {note ? <span className="text-muted-foreground block text-xs">{note}</span> : null}
      </dd>
    </>
  );
}

function EventDetail({
  item,
  tenantName,
  onActor,
  onTenant,
  onTarget,
}: {
  item: PlatformEventItem;
  tenantName: (id: string) => string | null;
  onActor: (actor: { userId: string; email: string }) => void;
  onTenant: (tenantId: string) => void;
  onTarget: (target: NonNullable<PlatformEventItem['target']>) => void;
}) {
  const details = detailRows(item.details);
  const { actor, target } = item;
  return (
    <dl className="grid gap-x-6 gap-y-1.5 text-[13px] sm:grid-cols-[auto_minmax(0,1fr)]">
      <Field label="기록 ID">
        <span className="font-mono text-xs">{item.event_id}</span>
      </Field>
      <Field label="시각">{formatKst(item.occurred_at, '24h')}</Field>
      <Field label="행동">
        {actionLabel(item.action)} <span className="text-muted-foreground font-mono text-xs">{item.action}</span>
      </Field>
      <Field label="행위자">
        {actor.kind === 'USER' ? (
          <>
            {actor.email}
            <span className="text-muted-foreground"> · {actorAccountLabel(actor)}</span>{' '}
            <button type="button" onClick={() => onActor({ userId: actor.user_id, email: actor.email })} className={TEXT_BUTTON}>
              이 행위자만
            </button>
          </>
        ) : (
          actorKindLabel(actor.kind)
        )}
      </Field>
      <Field label="고객사">
        {item.tenant_id === null ? (
          '없음'
        ) : (
          <>
            <TenantRef id={item.tenant_id} name={tenantName(item.tenant_id)} />{' '}
            <button type="button" onClick={() => onTenant(item.tenant_id ?? '')} className={TEXT_BUTTON}>
              이 고객사만
            </button>
          </>
        )}
      </Field>
      <Field label="대상">
        {target === null ? (
          '없음'
        ) : (
          <>
            <TargetRef item={item} tenantName={tenantName} />{' '}
            <button type="button" onClick={() => onTarget(target)} className={TEXT_BUTTON}>
              이 대상만
            </button>
          </>
        )}
      </Field>
      {details.map((d) => (
        <Field key={d.key} label={d.label}>
          <span className="font-mono text-xs">{d.value}</span>
        </Field>
      ))}
      <Field label="세션 ID">
        {item.session_id === null ? '없음' : <span className="font-mono text-xs">{plainText(item.session_id)}</span>}
      </Field>
      <Field label="요청 ID" note={item.request_id === null ? null : REQUEST_ID_NOTE}>
        {item.request_id === null ? '없음' : <span className="font-mono text-xs">{plainText(item.request_id)}</span>}
      </Field>
      <Field label="접속지 IP" note={sourceIpNote(item)}>
        {item.source_ip === null ? '없음' : <span className="font-mono text-xs">{item.source_ip}</span>}
      </Field>
      <Field label="브라우저 정보">
        {item.user_agent === null ? '없음' : <span className="font-mono text-xs">{plainText(item.user_agent)}</span>}
      </Field>
    </dl>
  );
}
