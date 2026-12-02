'use client';

// INC-002 인시던트 상세 본문 — 화면설계서 v1.5 §4.5. A 변형(FINOPS) 기준으로 세운 공통 골격입니다.
//
// ACT-001 모달의 상태(선택한 런북·멱등 키)를 **수행된 조치(중간)와 제안 조치(하단) 두 곳이 함께**
// 열고, 그 결과를 ACT-002 패널(맨 아래)이 받는다. 세 지점이 한 상태를 공유해야 해서 이 파일 전체를
// 클라이언트 경계로 둔다 — Context를 새로 세우는 것보다 이쪽이 작다.

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';

import { TIP_ANCHOR, TipBox } from '@/components/admin-dashboard/chart-parts';
import {
  useEvidenceExportBlockedReason,
  useExecuteBlockedReason,
  useResolveBlockedReason,
} from '@/components/auth/session-provider';
import { CandidateRecommendation } from '@/components/incidents/candidate-recommendation';
import { CloseIncidentDialog } from '@/components/incidents/close-incident-dialog';
import { CopyButton } from '@/components/copy-button';
import { Row } from '@/components/detail-row';
import {
  ActionExecuteDialog,
  type ExecuteOutcome,
} from '@/components/incidents/action-execute-dialog';
import {
  ExecutionStatusPanel,
  type ExecutionTransition,
} from '@/components/incidents/execution-status-panel';
import { EmptyState } from '@/components/empty-state';
import { ReportDraft } from '@/components/incidents/report-draft';
import { ExecutionStatusBadge, StatusBadge } from '@/components/status-badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Separator } from '@/components/ui/separator';
import { useRealtime } from '@/components/realtime-provider';
import type { ActionCandidate, ActionRequest } from '@/lib/action-request';
import {
  AUTO_ISOLATION_BLOCKED_NOTICES,
  agentWaitNotice,
  inAgentWaitWindow,
  preMitigationRecordNote,
} from '@/lib/auto-isolation-notice';
import { appendTransition, latchAgentWaitAt } from '@/lib/realtime-events';
import { actorLabel } from '@/lib/activity-log';
import { evidenceExportUrl, newIdempotencyKey } from '@/lib/api/client';
import { isTerminalStatus } from '@/lib/execution-status';
import {
  GUARDRAIL_STEP_LABELS,
  UNCONFIRMED,
  auditGapNotice,
  executionRows,
  latestResolution,
  startedByLabel,
  type ExecutionRow,
  type IncidentAudit,
} from '@/lib/incident-investigation';
import { closureAction, closureBlockedReason, RESOLUTION_LABELS } from '@/lib/incident-closure';
import { proposalButtons } from '@/lib/proposal-buttons';
import { USAGE_GUIDE_PATH } from '@/lib/return-to';
import { joinBlockedReasons } from '@/lib/roles';
import { RUNBOOK_LABELS, incidentTitle } from '@/lib/enum-labels';
import { formatUsd, savingsBreakdown, type SavingsBreakdown } from '@/lib/savings';
import { cn, formatKst } from '@/lib/utils';
import type {
  AssetItem,
  AnalysisFailureReason,
  AnalysisNoActionReason,
  AnalysisResultStatus,
  IncidentResponse,
  IsoDateTime,
  RunbookId,
  SavingsReason,
} from '@/types/api';

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="flex flex-col gap-2">
      <h2 className="text-muted-foreground text-xs font-medium">{title}</h2>
      {children}
    </section>
  );
}

function formatReleaseExpiry(iso: string): string {
  return formatKst(iso, '24h').replace(
    /^(\d{4})\. (\d{1,2})\. (\d{1,2})\. (\d{2}:\d{2}):\d{2} KST$/,
    (_, year: string, month: string, day: string, time: string) =>
      `${year}-${month.padStart(2, '0')}-${day.padStart(2, '0')} ${time} (KST)`,
  );
}

const ANALYSIS_LABELS: Record<AnalysisResultStatus, string> = {
  PENDING: '분석 대기',
  IN_PROGRESS: '분석 중',
  PROPOSALS_GENERATED: 'AI 조치 제안 생성',
  NO_PROPOSAL: 'AI 조치 제안 없음',
  GUARDRAIL_REJECTED: '모든 AI 제안이 가드레일에서 거절됨',
  FAILED: '분석 실패',
  NO_ACTION_AVAILABLE: 'AI가 제공할 조치 없음 (이전 기록)',
  UNAVAILABLE: '저장된 평가 기록만으로 분석 결과를 확인할 수 없음',
};

const NO_ACTION_REASON_NOTICES: Record<AnalysisNoActionReason, string> = {
  NO_ACTION_AVAILABLE: '이 위협·자산에 제공할 자동 조치가 없습니다.',
  SOURCE_ADDRESS_UNSUPPORTED: 'IPv6 출발지는 NACL 차단을 지원하지 않습니다.',
  NACL_TARGET_UNAVAILABLE: 'NACL 차단에 필요한 대상을 확인할 수 없습니다.',
};

const CONTRACT_FAILURE_NOTICE = '진단 결과가 서버 검증을 통과하지 못했습니다. 근거 부족이나 조치 불필요 판정이 아닙니다.';
const FAILURE_REASON_NOTICES: Record<AnalysisFailureReason, string> = {
  MODEL_REJECTED: '모델 호출이 거절되었습니다. 인증·요청 오류 또는 이전 기록의 모델 응답 거부일 수 있어 원인을 구분할 수 없습니다.',
  MODEL_REFUSAL: '모델이 진단 응답 생성을 거부했습니다.',
  MODEL_CONTRACT_VIOLATION: '모델 요청·응답 형식을 처리하지 못했습니다. 근거 부족이나 조치 불필요 판정이 아닙니다.',
  MODEL_UNAVAILABLE: '모델 서비스의 시간 초과·일시 오류로 진단을 완료하지 못했습니다.',
  INSUFFICIENT_EVIDENCE: '진단에 필요한 근거가 부족합니다. 위협이 없거나 조치가 불필요하다는 뜻은 아닙니다.',
  RUNBOOK_NOT_OFFERED: CONTRACT_FAILURE_NOTICE,
  TARGET_NOT_ALLOWED: CONTRACT_FAILURE_NOTICE,
  SERVER_PARAMETER_UNAVAILABLE: '자동 조치에 필요한 서버 값을 준비하지 못했습니다.',
  CANDIDATE_CONTRACT_VIOLATION: CONTRACT_FAILURE_NOTICE,
  OUTPUT_CONTRACT_VIOLATION: CONTRACT_FAILURE_NOTICE,
  DECISION_MISMATCH: CONTRACT_FAILURE_NOTICE,
  EVIDENCE_NOT_IN_INPUT: CONTRACT_FAILURE_NOTICE,
  REVIEWED_RISK_MISMATCH: CONTRACT_FAILURE_NOTICE,
  SERVER_VALUE_MISMATCH: CONTRACT_FAILURE_NOTICE,
  SSH_DENY_PARAMETER_MISMATCH: CONTRACT_FAILURE_NOTICE,
  UNSTORABLE_VALUE: CONTRACT_FAILURE_NOTICE,
  GRAPH_INPUT_UNAVAILABLE: '진단 입력을 준비하지 못했습니다. 근거 부족이나 조치 불필요 판정이 아닙니다.',
  NO_ACTION_AVAILABLE: NO_ACTION_REASON_NOTICES.NO_ACTION_AVAILABLE,
  SOURCE_ADDRESS_UNSUPPORTED: NO_ACTION_REASON_NOTICES.SOURCE_ADDRESS_UNSUPPORTED,
  ANALYSIS_RETRY_EXHAUSTED: '분석 재시도 한도에 도달해 진단을 완료하지 못했습니다.',
};

/**
 * 분석 결과 — 서버가 계산해 저장한 값(`analysis_result`)이다. AI 서술(`summary_lines`)과 구역을 나눈다(#622 해석 5).
 * 종료 상태로 분석 성공·실패를 추정하지 않는다. 저장된 분석 결과는 종료 후에도 보여 준다. FINOPS는 언제나 null이라 그리지 않는다.
 */
function AnalysisArea({ incident }: { incident: IncidentResponse }) {
  const result = incident.analysis_result;
  if (result === null) return null;
  const failureReason = result.failure_reason;
  const noActionReason = result.no_action_reason;
  return (
    <Section title="분석 결과">
      <p className="text-sm">{ANALYSIS_LABELS[result.status]}</p>
      {failureReason != null ? (
        <div className="flex flex-col gap-1 text-sm">
          <p className="text-muted-foreground text-xs">
            {result.status === 'NO_ACTION_AVAILABLE' ? '조치 없음 사유' : '실패 사유'}
          </p>
          <p>{Object.hasOwn(FAILURE_REASON_NOTICES, failureReason)
            ? FAILURE_REASON_NOTICES[failureReason]
            : '알 수 없는 분석 실패 사유입니다. 저장된 사유 코드를 확인하세요.'}</p>
          <code className="text-muted-foreground font-mono text-xs break-all">{failureReason}</code>
        </div>
      ) : result.status === 'FAILED' ? (
        <p className="text-sm">분석 실패 사유가 저장되어 있지 않습니다.</p>
      ) : null}
      {noActionReason != null ? (
        <div className="flex flex-col gap-1 text-sm">
          <p className="text-muted-foreground text-xs">자동 조치 없음 사유</p>
          <p>{Object.hasOwn(NO_ACTION_REASON_NOTICES, noActionReason)
            ? NO_ACTION_REASON_NOTICES[noActionReason]
            : '서버가 제공할 자동 조치가 없습니다. 저장된 사유 코드를 확인하세요.'}</p>
          <code className="text-muted-foreground font-mono text-xs break-all">{noActionReason}</code>
        </div>
      ) : null}
      {result.status === 'NO_PROPOSAL' || result.status === 'NO_ACTION_AVAILABLE' || noActionReason != null ? (
        <p className="text-muted-foreground text-xs">
          자동 조치 제안이 없다는 뜻이며, 조치가 불필요하거나 위협이 해소됐다는 뜻은 아닙니다.
        </p>
      ) : null}
      {result.guardrail_rejections.length > 0 ? (
        <ul className="flex flex-col gap-1">
          {result.guardrail_rejections.map((rejection, i) => (
            <li key={`${rejection.runbook_id}:${i}`}>
              <Row label={RUNBOOK_LABELS[rejection.runbook_id]}>
                {GUARDRAIL_STEP_LABELS[rejection.failed_step]} 거절
                {rejection.reason_code !== null ? (
                  <code className="text-muted-foreground ml-2 font-mono text-xs">{rejection.reason_code}</code>
                ) : null}
              </Row>
            </li>
          ))}
        </ul>
      ) : null}
    </Section>
  );
}

/** AI 요약 3줄. 분석 상태는 위 「분석 결과」가 말하므로 여기서는 서술만 보인다. */
function SummaryLines({ incident }: { incident: IncidentResponse }) {
  if (incident.summary_lines.length === 0) {
    return (
      <p className="text-muted-foreground text-sm">
        {incident.status === 'ANALYZING' ? '분석 중' : '저장된 판단 근거가 없습니다.'}
      </p>
    );
  }
  return (
    <ol className="flex list-decimal flex-col gap-1.5 pl-5 text-sm">
      {incident.summary_lines.map((line, i) => (
        <li key={i}>{line}</li>
      ))}
    </ol>
  );
}

/**
 * 위협 맥락 — 저장된 위협 관측 1건에서 온다. null은 문맥 부재이지 위협 없음 판정이 아니라 그때는 행을 두지 않는다.
 * SSH의 `source_ip`는 관측된 출발지이고, OPEN_IP의 `exposed_cidr`는 보안 그룹이 연 범위라 공격자 IP가 아니다.
 */
function ThreatContextRows({ incident }: { incident: IncidentResponse }) {
  const context = incident.threat_context;
  if (context === null) return null;
  if (context.event_type === 'SSH_BRUTE_FORCE') {
    return (
      <Row label="관측된 출발지">
        <code className="font-mono text-xs">{context.source_ip}</code>
      </Row>
    );
  }
  return (
    <>
      <Row label="허용 범위">
        <code className="font-mono text-xs">{context.exposed_cidr}</code>
      </Row>
      <p className="text-muted-foreground text-xs">보안 그룹이 연 범위이며 공격자 IP가 아닙니다.</p>
    </>
  );
}

/**
 * 근거 내려받기(#488 · PR #616). 서버가 `EXECUTE_ACTION`으로 거르므로 그 권한이 없으면 버튼을 비활성으로 두고
 * 이유를 적는다 — 숨기면 조회 전용 계정은 근거 파일이 있다는 것 자체를 모른다.
 *
 * `fetch` + Blob이 아니라 `<a>` 이동으로 받는다. 서버의 `Content-Disposition: attachment`가 파일명
 * (`incident-{id}-evidence.{md|json}`)을 정하므로 CORS `expose_headers`를 넓히지 않는다. 다른 출처의 `download`
 * 속성은 브라우저가 무시하지만 첨부 응답이라 화면은 그대로 남는다. 오류(401 · 403 · 413)는 JSON 본문이라 새 탭에 연다.
 */
function EvidenceExport({ incidentId }: { incidentId: string }) {
  const blocked = useEvidenceExportBlockedReason();
  const formats = [
    { format: 'md', label: 'Markdown 내려받기' },
    { format: 'json', label: 'JSON 내려받기' },
  ] as const;
  return (
    <div className="flex flex-wrap items-center gap-2">
      {formats.map(({ format, label }) =>
        blocked === null ? (
          <Button key={format} asChild variant="outline" size="sm">
            <a href={evidenceExportUrl(incidentId, format)} download target="_blank" rel="noopener noreferrer">
              {label}
            </a>
          </Button>
        ) : (
          <Button key={format} type="button" variant="outline" size="sm" disabled>
            {label}
          </Button>
        ),
      )}
      {blocked !== null ? <span className="text-muted-foreground text-xs">{blocked}</span> : null}
    </div>
  );
}

/**
 * 위험도 영역 — SECOPS(B 변형) 전용이다(§4.5).
 * FINOPS는 계약이 세 필드를 전부 null로 강제하므로 **영역 자체를 렌더하지 않는다**(§3.3).
 * 빈 배지를 남기면 "판정을 못 받은 위협"으로 읽힌다.
 */
function RiskArea({
  incident,
  agentWaitAt,
}: {
  incident: IncidentResponse;
  agentWaitAt: IsoDateTime | null;
}) {
  if (incident.initial_risk_level === null) return null;
  const recordNote = preMitigationRecordNote(incident);

  return (
    <Section title="위험도">
      <div className="flex flex-col gap-1.5">
        {/* ⏳ 판정 사유·정책 버전·판정 시각은 계약에 필드가 없다(9장 #30) — 등급만 표시한다. */}
        <Row label="초기 판정">
          <StatusBadge field="risk_level" value={incident.initial_risk_level} />
        </Row>
        {/* ADR-0005 1차 개정(#583) 뒤 SecOps 그래프는 등급을 다시 내지 않아 새 건은 항상 null이다.
            값이 남은 과거 행에서만 이전 방식의 결과임을 밝혀 보여 주고, null이면 행을 두지 않는다. */}
        {incident.reviewed_risk_level !== null ? (
          <Row label="AI 재평가(이전 방식)">
            <StatusBadge field="risk_level" value={incident.reviewed_risk_level} />
          </Row>
        ) : null}
        {incident.response_mode !== null ? (
          <Row label="대응">
            <StatusBadge field="response_mode" value={incident.response_mode} />
          </Row>
        ) : null}
        {recordNote !== null ? (
          <Row label="조치 기록">
            <span className="text-muted-foreground">{recordNote}</span>
          </Row>
        ) : null}
      </div>
      <AgentWaitNotice incident={incident} agentWaitAt={agentWaitAt} />
    </Section>
  );
}

/** 미산출 사유 표시 — 모델이 못 낸 것과 서버가 계약 위반으로 버린 것을 같은 말로 덮지 않는다. */
const SAVINGS_REASON_LABELS: Record<SavingsReason, string> = {
  MODEL_UNAVAILABLE: 'AI가 추정을 내지 못함',
  MISSING_ESTIMATE: '추정값 누락',
  INVALID_ESTIMATE: '추정값 오류',
  CONTEXT_MISMATCH: '대상 정보 불일치',
};

/**
 * 절감 예상 영역 — FINOPS(A 변형) 전용이다. SECOPS의 `위험도` 자리에 선다(2026-09-29).
 * 자산 인시던트에서 관제자가 가장 먼저 알아야 할 수는 "이 제안을 채택하면 월 얼마를 아끼나"다.
 *
 * 값은 후보 런북의 `ai_savings_estimate`(RIGHTSIZING에만 실림)이며 **AI 참고 추정**이다 — 실제
 * 청구액이 아니라 모델 추정 단가 × 730시간(#347). 금액 옆에 그 사실을 함께 적는다(`lib/savings.ts` 머리말).
 * 추정이 없거나 실패한 후보를 $0으로 그리지 않는다 — 0원은 "절감이 없다"는 단언이다.
 */
/**
 * 절감 막대 — 현재 월 비용 한 줄을 "조정 후 비용 | 절감"으로 쪼갠다. 막대 길이는 **이 영역에서
 * 가장 비싼 현재 비용** 기준이라 후보가 둘 이상이어도 한 축으로 비교된다(축은 하나).
 *
 * 색: 절감은 계열 색 `--chart-series-3`, 남는 비용은 물러서는 무채색이다. 두 색은 dataviz 팔레트
 * 검사에서 색각 분리·명도 차를 통과했지만 무채색은 표면 대비가 3:1에 못 미쳐(WARN) **금액을
 * 글자로 함께 적는다** — 색만으로 값을 읽게 두지 않는다.
 */
function SavingsBar({ breakdown, scale }: { breakdown: SavingsBreakdown; scale: number }) {
  const { current, remaining, saving, ratio } = breakdown;
  const pct = (v: number) => `${scale === 0 ? 0 : (v / scale) * 100}%`;
  const percent = Math.round(ratio * 100);
  return (
    <div className="flex flex-col gap-1">
      <div
        role="img"
        aria-label={`현재 월 ${formatUsd(current)} 중 ${formatUsd(saving)}(${percent}%) 절감, 조정 후 ${formatUsd(remaining)}`}
        // 말풍선이 막대 위로 나와야 하므로 overflow로 둥글리지 않고 양 끝 칸을 각각 둥글린다
        className="flex h-3 gap-0.5"
      >
        {remaining > 0 ? (
          <span
            className={cn(TIP_ANCHOR, 'h-full rounded-l-sm bg-neutral-300 last:rounded-r-sm dark:bg-neutral-600')}
            style={{ width: pct(remaining) }}
          >
            <TipBox align="start">조정 후 월 비용 {formatUsd(remaining)}</TipBox>
          </span>
        ) : null}
        {saving > 0 ? (
          <span
            className={cn(TIP_ANCHOR, 'h-full rounded-r-sm first:rounded-l-sm')}
            style={{ width: pct(saving), backgroundColor: 'var(--chart-series-3)' }}
          >
            <TipBox align="end">
              월 절감 예상 {formatUsd(saving)} ({percent}%)
            </TipBox>
          </span>
        ) : null}
      </div>
      <div className="text-muted-foreground flex justify-between gap-3 font-mono text-xs tabular-nums">
        <span>
          조정 후 {formatUsd(remaining)} / 현재 {formatUsd(current)}
        </span>
        <span className="text-foreground">
          −{formatUsd(saving)} ({percent}%)
        </span>
      </div>
    </div>
  );
}

function SavingsLegend() {
  return (
    <div className="text-muted-foreground flex gap-3 text-xs">
      <span className="flex items-center gap-1.5">
        <span className="size-2.5 rounded-sm bg-neutral-300 dark:bg-neutral-600" />
        조정 후 월 비용
      </span>
      <span className="flex items-center gap-1.5">
        <span className="size-2.5 rounded-sm" style={{ backgroundColor: 'var(--chart-series-3)' }} />
        절감
      </span>
    </div>
  );
}

function SavingsArea({ incident }: { incident: IncidentResponse }) {
  if (incident.category !== 'FINOPS') return null;

  const estimates = incident.recommendations.flatMap((rec) =>
    rec.ai_savings_estimate === null ? [] : [{ rec, estimate: rec.ai_savings_estimate }],
  );
  const amounts = estimates
    .filter(({ estimate }) => estimate.status === 'ESTIMATED' && estimate.amount !== null)
    .map(({ estimate }) => Number(estimate.amount))
    .filter(Number.isFinite);
  const best = amounts.length > 0 ? Math.max(...amounts) : null;
  const breakdowns = new Map(
    estimates.flatMap(({ rec, estimate }) => {
      const b = savingsBreakdown(estimate);
      return b === null ? [] : [[rec.runbook_id, b] as const];
    }),
  );
  const scale = Math.max(0, ...[...breakdowns.values()].map((b) => b.current));

  return (
    <Section title="절감 예상 (AI 추정)">
      {estimates.length === 0 ? (
        <p className="text-muted-foreground text-sm">
          {incident.status === 'ANALYZING'
            ? '분석 중입니다. 분석이 끝나면 이 자리에 월 절감액이 생깁니다.'
            : '이 제안에는 비용 추정이 없습니다(스펙 조정 조치에만 추정이 붙습니다).'}
        </p>
      ) : (
        <Card className="gap-2 p-4">
          <div className="flex items-baseline justify-between gap-3">
            <span className="text-muted-foreground text-xs">채택 시 월 절감 예상</span>
            <span className="font-mono text-2xl font-semibold tabular-nums">
              {best === null ? '-' : `${formatUsd(best)}`}
              {best === null ? null : <span className="text-muted-foreground text-sm font-normal"> /월</span>}
            </span>
          </div>
          <ul className="flex flex-col gap-1.5 border-t pt-2 text-sm">
            {estimates.map(({ rec, estimate }) => (
              <li key={rec.runbook_id} className="flex flex-col gap-0.5">
                <span className="flex items-baseline justify-between gap-3">
                  <span>
                    {RUNBOOK_LABELS[rec.runbook_id]}
                    {estimate.basis !== null ? (
                      <span className="text-muted-foreground ml-2 font-mono text-xs">
                        {estimate.basis.current_instance_type} → {estimate.basis.target_instance_type}
                      </span>
                    ) : null}
                  </span>
                  <span className="font-mono tabular-nums">
                    {estimate.status === 'ESTIMATED' && estimate.amount !== null
                      ? `${formatUsd(Number(estimate.amount))}/월`
                      : `추정 불가 · ${estimate.reason === null ? '사유 없음' : SAVINGS_REASON_LABELS[estimate.reason]}`}
                  </span>
                </span>
                {breakdowns.has(rec.runbook_id) ? (
                  <SavingsBar breakdown={breakdowns.get(rec.runbook_id)!} scale={scale} />
                ) : null}
                {estimate.basis !== null ? (
                  <span className="text-muted-foreground text-xs">{estimate.basis.explanation}</span>
                ) : null}
              </li>
            ))}
          </ul>
          {breakdowns.size > 0 ? <SavingsLegend /> : null}
          <p className="text-muted-foreground text-xs">
            모델 추정 단가 × 730시간(온디맨드·Linux 인스턴스 비용)이며 실제 청구액이 아닙니다.
          </p>
        </Card>
      )}
    </Section>
  );
}

/**
 * B-Medium 타임아웃 고지(§4.5) — 승인 전까지 조치는 수행되지 않지만, 1분 미응답이면 서버가
 * `TIMEOUT_ISOLATION_1M`으로 자동 격리한다는 사실을 **대기 중에 미리** 알린다.
 *
 * **초 단위 카운트다운 대신 절대 시각 2종을 쓴다**(2026-08-27 확정 · SSOT §확정 결정 로그).
 * 1분을 실시간으로 지켜보게 하는 화면이 1차 시연 범위 밖이고(`docs/E2E_DEMO_SCENARIOS.md`),
 * 초를 세면 클라이언트 시계 오차가 그대로 화면 값이 된다.
 *
 * 기준 시각의 **원천은 서버로 두는 것이 확정 방향**이나 응답 필드 신설이 발동 엔진
 * (`TIMEOUT_ISOLATION_1M` 스케줄러 잡 · Risk Evaluator)과 같은 묶음으로 미뤄졌다. 그때까지는
 * `INCIDENT_UPDATED`의 `occurred_at`에서 파생한 **잠정 표기**다 — 그 이벤트를 못 본 진입
 * (재접속·목록에서 나중에 열기)은 시각 없이 고정 안내문으로 떨어진다.
 *
 * Low는 같은 `AGENT_WAIT`이지만 타임아웃 자동 격리가 없어 이 블록을 뺀다(§4.5 · SSOT §3단계 위험 대응).
 *
 * 기준 등급은 **`initial_risk_level`만** 본다(2026-08-25 확정, SSOT §확정 결정 로그).
 * `reviewed_risk_level`(이전 방식의 AI 재평가 값 — ADR-0005 1차 개정 이후 새 인시던트는 null)은
 * 초기 판정을 덮어쓰지 않는 관제자 참고값이라 자동 행동을 가르지 않는다 — `response_mode`도
 * 초기 판정에서만 파생된다(`packages/schemas/events.py` `_EXPECTED_MODE_BY_RISK`). AI 재평가가
 * 자동 행동을 바꾸려면 상태 전이 계약이 먼저 필요하다(Risk Evaluator, SSOT §미해결 6번).
 *
 * 서버가 `auto_isolation_block`을 주면 자동 격리 예고를 정지 또는 승인 필요 안내로 바꾼다(#532). 판정 규칙은
 * `@/lib/auto-isolation-notice`에 있다.
 */
function AgentWaitNotice({
  incident,
  agentWaitAt,
}: {
  incident: IncidentResponse;
  agentWaitAt: IsoDateTime | null;
}) {
  // 기준은 `AGENT_WAIT` 전환을 알린 INCIDENT_UPDATED의 occurred_at이다 — **수신 시각을 쓰지
  // 않는다**(합의 2026-08-14). 수신 기준이면 재접속마다 시간이 늘어난다. 파싱 불가한 값은
  // null로 떨어져 아래 고정 안내문이 받는다(PR #187 리뷰).
  const notice = agentWaitNotice(incident, agentWaitAt);
  if (notice === null) return null;

  if (notice.kind === 'BLOCKED') {
    return (
      <div className="border-border bg-muted/50 flex flex-col gap-1.5 rounded-md border p-3 text-sm">
        <p className="font-medium">{AUTO_ISOLATION_BLOCKED_NOTICES[notice.block]}</p>
      </div>
    );
  }

  return (
    <div className="border-danger/30 bg-danger/5 flex flex-col gap-1.5 rounded-md border p-3 text-sm">
      <p>승인 전까지 조치는 수행되지 않습니다.</p>
      {notice.kind === 'SCHEDULED' ? (
        // formatKst는 timeZone을 고정하므로 서버·클라이언트가 같은 문자열을 만든다.
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">
          <dt className="text-muted-foreground text-xs">제안 생성</dt>
          <dd className="font-mono text-xs tabular-nums">{formatKst(notice.startedAt)}</dd>
          <dt className="text-muted-foreground text-xs">실행 예정</dt>
          <dd className="text-danger font-mono text-xs font-medium tabular-nums">
            {formatKst(notice.deadlineAt)}
          </dd>
        </dl>
      ) : (
        // 전환 이벤트를 못 받았거나 값이 계약 밖이면 시각 없이 고정 안내문을 쓴다(§4.5).
        <p className="text-danger font-medium">1분 안에 응답하지 않으면 서버가 자동으로 격리합니다.</p>
      )}
    </div>
  );
}

/**
 * 수행된 조치(§4.5 B 변형) — `executions[]`를 항목별로 그린다.
 * `executions = []`이면 **영역 자체를 렌더하지 않는다**(§3.3).
 *
 * 상태는 `ExecutionStatusBadge`로 그린다 — Incident status와 의미가 달라 배지를 분리했고(§3.2),
 * `FAILED`(AWS 변경 없음)와 `ROLLBACK_FAILED`(변경된 채 복구 실패·CRITICAL)를 합치지 않는다.
 *
 * 복구 버튼은 **항목별 `available_recovery_runbook_ids`로만** 판정한다(§4.5) — 이 목록이 비어 있다고
 * 비가역인 것이 아니라 "백업 기반 롤백이 붙어 있느냐"만 나타낸다. 요청 구성·멱등 키는 ACT-001
 * 모달(§4.6) 소관이라 여기서는 모달을 열기만 한다.
 *
 * 요청 주체 · 대상은 감사 목록의 예약 기록(`ACTION_EXECUTION_STARTED`)에서만 온다(#544 C · #622 해석 4). 기록이 없는
 * 실행이나 감사 목록을 읽지 못한 경우는 "확인 안 됨"이며, 추천의 `target_arn`이나 `subject_arn`으로 채우지 않는다.
 * 예약 기록은 실행 결과가 아니다 — 결과는 배지(`status`)로만 본다(해석 1). 원복 자식은 원 실행 카드 안에 묶는다.
 */
function ExecutionsArea({
  incident,
  audit,
  locked,
  roleBlocked,
  onRecover,
}: {
  incident: IncidentResponse;
  audit: IncidentAudit;
  /** `ACTION_IN_PROGRESS`면 같은 Incident의 실행 버튼을 전부 비활성화한다(§4.5). */
  locked: boolean;
  /** 역할이 조치를 막는 이유(조회 전용 · 역할 미확인). null이면 누를 수 있다(#492 PR 2). */
  roleBlocked: string | null;
  onRecover: (runbookId: RunbookId, originExecutionId: string) => void;
}) {
  if (incident.executions.length === 0) return null;
  const rows = executionRows(incident.executions, audit.kind === 'ready' ? audit.items : []);
  const notice = auditGapNotice(audit, '요청 주체와 대상을');

  return (
    <Section title="수행된 조치">
      {notice === null ? null : <p className="text-muted-foreground text-xs">{notice}</p>}
      <ul className="flex flex-col gap-2">
        {rows.map((row) => (
          <li key={row.execution.execution_id}>
            <Card className="gap-2 p-4">
              <ExecutionBody row={row} locked={locked} roleBlocked={roleBlocked} onRecover={onRecover} />
              {row.recoveries.length > 0 ? (
                <ul className="flex flex-col gap-2 border-l-2 pl-3">
                  {row.recoveries.map((child) => (
                    <li key={child.execution.execution_id} className="flex flex-col gap-2">
                      <span className="text-muted-foreground text-xs">원복</span>
                      <ExecutionBody row={child} locked={locked} roleBlocked={roleBlocked} onRecover={onRecover} />
                    </li>
                  ))}
                </ul>
              ) : null}
            </Card>
          </li>
        ))}
      </ul>
    </Section>
  );
}

/** 실행 한 건의 머리 · 기록 · 복구 버튼. 원 실행과 원복 자식이 같은 모양을 쓴다. */
function ExecutionBody({
  row,
  locked,
  roleBlocked,
  onRecover,
}: {
  row: ExecutionRow;
  locked: boolean;
  roleBlocked: string | null;
  onRecover: (runbookId: RunbookId, originExecutionId: string) => void;
}) {
  const { execution, started } = row;
  const hold = execution.verification_hold ?? null;
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium">{RUNBOOK_LABELS[execution.runbook_id]}</span>
        <ExecutionStatusBadge value={execution.status} />
      </div>
      <div className="flex flex-col gap-1">
        <Row label="요청 주체">{started === null ? UNCONFIRMED : startedByLabel(started)}</Row>
        <Row label="대상">
          {started === null ? (
            UNCONFIRMED
          ) : (
            <code className="font-mono text-xs break-all">{started.target_arn}</code>
          )}
        </Row>
        {/* 예약 시각은 실행 행이 만들어진 시각이며 AWS 조치가 시작된 시각이 아니다(PR #629). */}
        <Row label="예약">{formatKst(execution.created_at)}</Row>
        <Row label="완료">{execution.finished_at === null ? '기록 없음' : formatKst(execution.finished_at)}</Row>
        {hold !== null ? (
          // UNVERIFIED는 실패가 아니라 결과 확인 불가다. 사유는 가드레일 ④와 같은 `PRECHECK_*` 표다(#622 해석 2).
          <Row label="결과 확인 보류">
            <code className="font-mono text-xs">{hold.reason_code}</code>
            <span className="text-muted-foreground ml-2 text-xs">
              조회 실패 {hold.attempts}회 · 마지막 {formatKst(hold.last_failed_at)}
            </span>
            {execution.status === 'UNVERIFIED' && execution.runbook_id === 'RUNBOOK_EC2_RIGHTSIZING' ? (
              <Link href={`${USAGE_GUIDE_PATH}#incidents-unverified`} target="_blank" rel="noopener noreferrer" className="text-link ml-2 text-xs underline">
                결과 확인 불가 안내 (새 탭)
              </Link>
            ) : null}
          </Row>
        ) : null}
      </div>
      <p className="text-muted-foreground text-xs">갱신 {formatKst(execution.updated_at)}</p>
      {execution.available_recovery_runbook_ids.length > 0 ? (
        <div className="flex flex-wrap items-center gap-2">
          {execution.available_recovery_runbook_ids.map((runbookId) => (
            <Button
              key={runbookId}
              type="button"
              variant="outline"
              size="sm"
              disabled={locked || roleBlocked !== null}
              onClick={() => onRecover(runbookId, execution.execution_id)}
            >
              {RUNBOOK_LABELS[runbookId]}
            </Button>
          ))}
          {roleBlocked !== null ? <span className="text-muted-foreground text-xs">{roleBlocked}</span> : null}
        </div>
      ) : null}
    </>
  );
}

/**
 * 제안 조치 버튼(§4.5 버튼 노출 규칙 표) — **계약이 정한 조건 외에는 어떤 실행 버튼도 만들지 않는다.**
 * 전부 확정 필드로 판정한다(§3.2.3 유도 규칙).
 *
 * | 조건 | 버튼 |
 * | --- | --- |
 * | `recommendations ≥ 1` | 후보 런북의 동작 계열로 정한 문구 — `proposalButtons` |
 * | `recommendations = []` | 실행 버튼 없음 |
 *
 * **문구의 축은 인시던트 분류가 아니라 후보 런북이다**(#363). 규칙 본문과 계열 표는
 * `@/lib/proposal-buttons`에 있고 DSH-001 「AI 조치 제안」 카드가 같은 함수를 쓴다 — 여기에 복제하지 않는다.
 *
 * `status = ANALYZING`은 계약이 `recommendations`를 빈 배열로 강제하므로 자연히 버튼이 사라진다.
 * `ACTION_IN_PROGRESS`면 같은 Incident의 실행 버튼을 전부 비활성화한다.
 *
 * 누르면 ACT-001 모달을 연다(§4.6) — 요청 3필드 구성·멱등 키·파괴적 조치 경고가 거기 있고,
 * 그것 없이 실행을 열면 계약을 어긴 요청이 나간다.
 */
function ProposalActions({
  incident,
  assets,
  locked,
  roleBlocked,
  resolveBlocked,
  onExecute,
  onCloseIncident,
}: {
  incident: IncidentResponse;
  /** 제안의 `target_arn`을 조인해 승인 모달에 자산 사실값을 넘긴다(#183). */
  assets: AssetItem[];
  locked: boolean;
  /** 역할이 조치를 막는 이유(조회 전용 · 역할 미확인). null이면 누를 수 있다(#492 PR 2). */
  roleBlocked: string | null;
  /** 종료 버튼을 막는 이유(`RESOLVE_INCIDENT`, #572 5번). 실행과 따로 받는다. */
  resolveBlocked: string | null;
  onExecute: (candidates: ActionCandidate[]) => void;
  onCloseIncident: () => void;
}) {
  if (incident.recommendations.length === 0) return null;

  const { approveLabel } = proposalButtons(incident);
  const blockedNote = joinBlockedReasons(roleBlocked, resolveBlocked);

  return (
    <div className="flex flex-wrap items-center gap-3">
      <Button
        type="button"
        disabled={locked || roleBlocked !== null}
        onClick={() =>
          onExecute(
            incident.recommendations.map((r) => ({
              runbookId: r.runbook_id,
              targetArn: r.target_arn,
              displayParameters: r.display_parameters,
              targetAsset: assets.find((a) => a.arn === r.target_arn) ?? null,
            })),
          )
        }
      >
        {approveLabel}
      </Button>
      <Button type="button" variant="outline" onClick={onCloseIncident}
        disabled={locked || resolveBlocked !== null || closureBlockedReason(incident) !== null}
        title={closureBlockedReason(incident) ?? undefined}>
        {closureAction(incident).label}
      </Button>
      {blockedNote !== null ? (
        <span className="text-muted-foreground text-xs">{blockedNote}</span>
      ) : locked ? (
        <span className="text-muted-foreground text-xs">
          진행 중인 실행이 있어 새 실행을 받지 않습니다.
        </span>
      ) : null}
    </div>
  );
}

export function IncidentDetail({
  incident,
  audit,
  assets,
  openExecutionId = null,
}: {
  incident: IncidentResponse;
  /** 이 인시던트의 감사 기록(`GET /audit-events?incident_id=`). 읽지 못해도 화면은 뜬다(app/incidents/[id]/page.tsx). */
  audit: IncidentAudit;
  /**
   * `GET /assets`의 수집 목록. 조회가 실패하면 빈 배열이다 — 인시던트 화면은 그래도 떠야 한다.
   * 두 곳이 조인해 쓴다: `subject_arn`(§4.5 대상 자산 블록)과 각 제안의 `target_arn`
   * (§4.6 승인 모달 조치 대상, #183 A안).
   */
  assets: AssetItem[];
  /**
   * `?execution=<id>` 딥링크(§4.4 목록에서 실행한 경우). 자체 URL이 없는 ACT-002를
   * 부모 화면이 열어 준다 — `?asset=`(AST-002, #138)과 같은 방식이다.
   * 값은 이미 받아 온 `executions[]`에서 찾으므로 재조회하지 않는다.
   */
  openExecutionId?: string | null;
}) {
  const router = useRouter();
  /** 조회 전용(VIEWER) · 역할 미확인이면 실행 · 복구 · 종료 버튼을 막는다. 화면 편의이고 실제 차단은 서버 403이다. */
  const executeBlocked = useExecuteBlockedReason();
  const resolveBlocked = useResolveBlockedReason();
  // 조인은 목록에서 찾는 것뿐이라 props에서만 파생한다(하이드레이션 안전). 시연 규모(자산 약 22건)에서
  // Map을 세울 이유가 없다 — 후보는 많아야 몇 건이다.
  const subject = assets.find((a) => a.arn === incident.subject_arn) ?? null;
  // 모달 인스턴스 = 이 객체 하나. 열 때마다 새로 만들어 **멱등 키를 인스턴스에 고정**한다(§4.6).
  const [request, setRequest] = useState<ActionRequest | null>(null);
  /** ACT-001 C 종료 확인 모달(v1.6). 실행 모달과 동시에 뜨지 않게 별도 상태로 둔다. */
  const [closing, setClosing] = useState(false);
  // 딥링크로 들어온 실행(#179). props에서만 파생하므로 서버·클라이언트가 같은 값을 만든다(하이드레이션 안전).
  const deepLinked =
    openExecutionId === null
      ? undefined
      : incident.executions.find((e) => e.execution_id === openExecutionId);
  const [outcome, setOutcome] = useState<ExecuteOutcome | null>(() =>
    deepLinked === undefined
      ? null
      : {
          // 딥링크로 들어온 것은 재요청 응답이 아니다 — `이미 접수된 요청입니다`를 띄우지 않는다.
          replayed: false,
          execution: {
            execution_id: deepLinked.execution_id,
            status: deepLinked.status,
            updated_at: deepLinked.updated_at,
          },
        },
  );
  const { connection, subscribeExecution, subscribeIncident } = useRealtime();
  /**
   * ACT-002 진행 기록 — `EXECUTION_UPDATED` 수신마다 한 줄 쌓는다(§4.7). WS에 사용자용 메시지
   * 필드가 없으므로(추가하지 않는다) **수신 시각과 status 전이만** 담는다.
   *
   * 딥링크 진입도 접수 행 하나로 시작한다 — 비우면 패널이 진행 기록을 빈 목록으로 그린다.
   */
  const [transitions, setTransitions] = useState<ExecutionTransition[]>(() =>
    deepLinked === undefined
      ? []
      : [{ at: deepLinked.updated_at, from: null, to: deepLinked.status }],
  );
  /**
   * B-Medium 대기 기준 시각 — `AGENT_WAIT` 전환을 알린 `INCIDENT_UPDATED`의
   * `occurred_at`이다(계약 합의 2026-08-14 · #155). **수신 시각을 쓰지 않는다.**
   *
   * 창에 **들어가는 순간 한 번만** 래치한다. 창 안에서 오는 후속 `INCIDENT_UPDATED`(AI 분석 결과
   * 도착 등)마다 다시 물리면 60초가 리셋돼 **서버 자동 격리보다 화면이 시간을 더 남았다고
   * 말한다**(PR #181 리뷰). 이벤트를 못 본 진입(재접속·목록에서 나중에 열기)은 null로 남고
   * 고정 안내문 fallback이 대신한다 — replay가 없는 계약의 결과다(§4.5 · ws.py).
   */
  const [waitBase, setWaitBase] = useState<IsoDateTime | null>(null);
  const lastIncidentEventRef = useRef<IsoDateTime | null>(null);

  useEffect(
    () =>
      subscribeIncident((action) => {
        if (action.incidentId !== incident.incident_id) return;
        lastIncidentEventRef.current = action.occurredAt;
      }),
    [subscribeIncident, incident.incident_id],
  );

  // Provider가 이벤트마다 재조회하므로 `incident`가 뒤이어 바뀐다 — 창 진입은 그때 판정된다.
  const inWindow = inAgentWaitWindow(incident);
  useEffect(() => {
    setWaitBase((prev) => latchAgentWaitAt(prev, inWindow, lastIncidentEventRef.current));
  }, [inWindow]);

  /**
   * §4.5 실행 잠금. `incident.status`는 서버 컴포넌트 prop이라 202 직후에는 아직 갱신되지 않는데,
   * 그 공백에 다른 런북을 누르면 **새 모달 = 새 멱등 키**라 계약의 Idempotency가 걸러 주지 못하고
   * 같은 대상에 두 번째 실제 실행이 나간다(PR #169 리뷰). 그래서 응답을 받은 즉시 로컬로도 잠근다.
   *
   * 잠금은 **비최종 상태 동안만**이다 — `FAILED`는 AWS 변경이 없어 재시도·다른 제안이 가능하고(§4.7),
   * 그때는 재조회된 서버 상태가 판단한다.
   */
  // 이 화면이 연 실행의 전이만 받는다 — 다른 인시던트·다른 실행의 이벤트는 무시한다.
  const watchedId = outcome?.execution.execution_id ?? null;
  useEffect(() => {
    if (watchedId === null) return;
    return subscribeExecution((action) => {
      if (action.executionId !== watchedId) return;
      setTransitions((prev) => appendTransition(prev, { at: action.updatedAt, status: action.status }));
      setOutcome((prev) =>
        prev === null
          ? prev
          : {
              ...prev,
              execution: {
                ...prev.execution,
                status: action.status,
                updated_at: action.updatedAt,
              },
            },
      );
    });
  }, [subscribeExecution, watchedId]);

  /**
   * 끊긴 동안 놓친 `EXECUTION_UPDATED` 복구. 재연결 재조회(§4.8 3)로 들어온 서버 실행 상태를
   * **렌더에서 파생한다** — 없으면 실행이 끝났는데도 패널이 비최종에 멈추고 아래 `locked`가
   * 안 풀려 **다음 조치를 아예 못 누른다**(PR #181 리뷰).
   *
   * state를 고치지 않고 파생하는 이유는 effect 안 setState가 연쇄 렌더이기 때문이다.
   * **최종 상태만** 받아서 재조회가 WS보다 늦게 도착해도 화면이 뒤로 돌지 않는다.
   */
  const served = watchedId === null
    ? undefined
    : incident.executions.find((e) => e.execution_id === watchedId);
  const missed =
    outcome !== null &&
    !isTerminalStatus(outcome.execution.status) &&
    served !== undefined &&
    isTerminalStatus(served.status)
      ? served
      : null;
  const shownOutcome =
    outcome === null || missed === null
      ? outcome
      : {
          ...outcome,
          execution: { ...outcome.execution, status: missed.status, updated_at: missed.updated_at },
        };
  // 같은 status면 appendTransition이 줄을 늘리지 않는다 — WS로 이미 받은 전이는 중복되지 않는다.
  const shownTransitions =
    missed === null
      ? transitions
      : appendTransition(transitions, { at: missed.updated_at, status: missed.status });

  const locked =
    incident.status === 'ACTION_IN_PROGRESS' ||
    (shownOutcome !== null && !isTerminalStatus(shownOutcome.execution.status));
  const subjectHref = subject ? `/monitoring?asset=${encodeURIComponent(subject.arn)}` : null;
  const resolvedBy = audit.kind === 'ready' ? latestResolution(audit.items) : null;
  const resolvedByNotice = auditGapNotice(audit, '종료 처리자를');

  function openAction(candidates: ActionCandidate[]) {
    setRequest({
      idempotencyKey: newIdempotencyKey(),
      incidentId: incident.incident_id,
      subjectArn: incident.subject_arn,
      candidates,
      variant: 'ACTION',
    });
  }

  function openRecovery(runbookId: RunbookId, originExecutionId: string) {
    // 복구 런북은 `available_recovery_runbook_ids`의 ID뿐이다 — 계약에 target·파라미터가 없다.
    // EC2 계열 둘은 되돌릴 대상이 인시던트 자산과 같지만, `RUNBOOK_SG_RECREATE`는 삭제된 SG를
    // 백업 레코드로만 가리켜(`SgRecreateParameters`) FE가 알 수 없다. 인시던트 자산이 EC2가 아닌
    // 격리 해제(SG 개방 뒤 인스턴스를 격리한 건)도 같다. 모르는 것을 인시던트 자산으로 메우면
    // 승인 화면이 틀린 사실을 근거로 내밀므로, 알 수 없으면 넘기지 않는다(자산 줄이 빠진다).
    const recoveryAsset =
      (runbookId === 'RUNBOOK_EC2_UNISOLATE' || runbookId === 'RUNBOOK_EC2_REVERT_SIZE') &&
      subject?.asset_type === 'EC2'
        ? subject
        : null;
    setRequest({
      idempotencyKey: newIdempotencyKey(),
      incidentId: incident.incident_id,
      subjectArn: incident.subject_arn,
      candidates: [{ runbookId, targetArn: null, displayParameters: null, targetAsset: recoveryAsset }],
      variant: 'RECOVERY',
      originExecutionId,
    });
  }

  return (
    <div className="flex max-w-3xl flex-col gap-6">
      <header className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-1">
          <StatusBadge field="category" value={incident.category} />
          <StatusBadge field="incident_status" value={incident.status} />
        </div>
        <h1 className="text-lg font-semibold">{incidentTitle(incident)}</h1>
        <p className="text-muted-foreground flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
          <code className="font-mono">{incident.incident_id}</code>
          <span>생성 {formatKst(incident.created_at)}</span>
          <span>갱신 {formatKst(incident.updated_at)}</span>
          <Link href={`${USAGE_GUIDE_PATH}#incidents`} target="_blank" rel="noopener noreferrer" className="text-link underline">
            인시던트 처리 가이드 (새 탭)
          </Link>
        </p>
      </header>

      <RiskArea incident={incident} agentWaitAt={waitBase} />
      <SavingsArea incident={incident} />

      <Separator />

      <Section title="대상 자산">
        <Card className="gap-1.5 p-4">
          <div className="flex flex-wrap items-center gap-2">
            {subject ? <StatusBadge field="asset_type" value={subject.asset_type} /> : null}
            {/* AST-002는 Drawer라 자체 URL이 없다 — 목록 화면에 ARN을 넘겨 그 항목을 연 채로 진입한다(§4.5 액션).
                수집 목록에 없는 자산이면 열 상세가 없으므로 링크를 걸지 않는다. */}
            {subject ? (
              <Link
                href={`/monitoring?asset=${encodeURIComponent(subject.arn)}`}
                className="hover:text-link font-medium underline-offset-4 hover:underline"
              >
                {subject.name ?? subject.resource_id}
              </Link>
            ) : (
              <span className="text-muted-foreground font-medium">수집 목록에 없는 자산</span>
            )}
          </div>
          <span className="flex items-center gap-1">
            <code className="text-muted-foreground font-mono text-xs break-all">
              {incident.subject_arn}
            </code>
            <CopyButton value={incident.subject_arn} label="ARN 복사" />
          </span>
          <ThreatContextRows incident={incident} />
        </Card>
      </Section>

      <AnalysisArea incident={incident} />

      <Section title="인시던트 분석 요약">
        <p className="text-muted-foreground text-xs">
          인시던트 전체의 분석 기록입니다. 아래 후보별 서버 규칙 판단과는 별개입니다.
        </p>
        <SummaryLines incident={incident} />
      </Section>

      <Section title="근거 데이터">
        <EvidenceExport incidentId={incident.incident_id} />
        {incident.evidence_ids.length === 0 ? (
          <EmptyState message="표시할 근거 데이터가 없습니다." />
        ) : (
          // 계약은 ID만 준다 — 내용 필드는 없다(합의 2026-08-14). 감사 대조용이라 복사가 본 기능이다.
          <ul className="flex flex-col gap-1">
            {incident.evidence_ids.map((id) => (
              <li key={id} className="flex items-center gap-1 text-sm">
                <code className="font-mono text-xs">{id}</code>
                <CopyButton value={id} />
              </li>
            ))}
          </ul>
        )}
      </Section>

      {/* 침해사고 신고는 보안 인시던트의 일이다. 서버는 분류를 거르지 않지만 비용 인시던트에는 두지 않는다. */}
      {incident.category === 'SECOPS' ? (
        <Section title="침해사고 신고 초안">
          <ReportDraft incidentId={incident.incident_id} />
        </Section>
      ) : null}

      <ExecutionsArea
        incident={incident}
        audit={audit}
        locked={locked}
        roleBlocked={executeBlocked}
        onRecover={openRecovery}
      />

      {closing ? (
        <CloseIncidentDialog
          incident={incident}
          locked={locked}
          onClose={() => setClosing(false)}
          // 종료 처리 성공 — 서버가 상태를 RESOLVED로 옮기고 남은 제안을 정리했다. 다시 읽는다.
          onResolved={() => {
            setClosing(false);
            router.refresh();
          }}
          // 409 INCIDENT_NOT_RESOLVABLE·404 — 화면이 낡았다(§4.6 응답 처리).
          onStale={() => {
            setClosing(false);
            router.refresh();
          }}
        />
      ) : null}

      <Section title="제안 조치">
        {incident.recommendations.length === 0 ? (
          <p className="text-muted-foreground text-sm">
            {incident.status === 'ANALYZING' ? '분석 중' : '실행할 제안이 없습니다.'}
          </p>
        ) : (
          <ul className="flex flex-col gap-2">
            {incident.recommendations.map((rec) => (
              <li key={rec.runbook_id}>
                <Card className="gap-2 p-4">
                  <p className="font-medium">{RUNBOOK_LABELS[rec.runbook_id]}</p>
                  {rec.runbook_id === 'RUNBOOK_NACL_RESTORE' && rec.expires_at != null ? (
                    <p className="text-muted-foreground text-sm">
                      시스템 해제 예정 · {formatReleaseExpiry(rec.expires_at)}
                    </p>
                  ) : null}
                  {/* display_parameters는 자유 형식 Record다 — FE가 key 표시명을 지어내지 않고 원문을 쓴다. */}
                  <dl className="flex flex-col gap-1 text-sm">
                    {Object.entries(rec.display_parameters).map(([key, value]) => (
                      <div key={key} className="flex items-start justify-between gap-3">
                        <dt className="text-muted-foreground font-mono text-xs">{key}</dt>
                        <dd className="text-right">{value}</dd>
                      </div>
                    ))}
                  </dl>
                  <span className="text-muted-foreground font-mono text-xs break-all">
                    {rec.target_arn}
                  </span>
                  {rec.runbook_id === 'RUNBOOK_EC2_ISOLATE' || rec.recommendation_basis != null ? (
                    <CandidateRecommendation recommendation={rec} />
                  ) : null}
                </Card>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <ProposalActions incident={incident} assets={assets} locked={locked} roleBlocked={executeBlocked}
        resolveBlocked={resolveBlocked} onExecute={openAction} onCloseIncident={() => setClosing(true)} />

      {incident.recommendations.length === 0 ? (
      <Section title={incident.status === 'RESOLVED' ? '종료 기록' : '인시던트 종료'}>
        {incident.status === 'RESOLVED' ? (
          <div className="flex flex-col gap-2 text-sm">
            <Row label="종료 판단">
              {incident.resolution === null ? '기록 없음' : RESOLUTION_LABELS[incident.resolution]}
            </Row>
            <Row label="종료 시각">{incident.resolved_at === null ? '기록 없음' : formatKst(incident.resolved_at)}</Row>
            {/* 종료 처리자는 감사 기록(`INCIDENT_RESOLVED`)에만 있다. 감사 기록 도입 전 종료나 읽기 실패는 "확인 안 됨"이다. */}
            <Row label="종료 처리">{resolvedBy === null ? UNCONFIRMED : actorLabel(resolvedBy.actor)}</Row>
            {/* 실행이 없는 인시던트는 「수행된 조치」 구역이 없어 조회 실패를 여기서 알린다(PR #647 리뷰). */}
            {resolvedBy === null && resolvedByNotice !== null ? (
              <p className="text-muted-foreground text-xs">{resolvedByNotice}</p>
            ) : null}
            <Row label="종료 사유"><span className="whitespace-pre-wrap break-words">{incident.resolution_note ?? '기록 없음'}</span></Row>
            <p className="text-muted-foreground text-xs">종료 판단은 위협 해소·차단 해제·최적화 완료를 뜻하지 않습니다.</p>
          </div>
        ) : (
          <div className="flex flex-col items-start gap-2">
            <p className="text-muted-foreground text-sm">
              {resolveBlocked ?? closureBlockedReason(incident) ?? (locked
                ? '진행 중인 실행이 끝난 뒤 종료할 수 있습니다.'
                : '현재 차단·설정을 변경하지 않고 종료합니다.')}
            </p>
            <Button type="button" variant="outline"
              disabled={locked || resolveBlocked !== null || closureBlockedReason(incident) !== null}
              onClick={() => setClosing(true)}>
              {closureAction(incident).label}
            </Button>
          </div>
        )}
      </Section>
      ) : null}

      {/* ACT-002 — 실행 흐름은 여기서 끝난다. 위쪽 판단 근거·근거 데이터·제안 조치는 그대로 남는다(§4.7). */}
      {shownOutcome ? (
        <ExecutionStatusPanel
          execution={shownOutcome.execution}
          replayed={shownOutcome.replayed}
          subjectHref={subjectHref}
          live={connection === 'open'}
          // 접수 행 + WS 전이가 모두 이 state에 들어 있다. outcome에서 파생하면 같은 리스너가
          // outcome을 덮어쓰면서 접수 시각·상태까지 최신값으로 뭉갠다(PR #181 리뷰).
          transitions={shownTransitions}
        />
      ) : null}

      <ActionExecuteDialog
        request={request}
        onClose={() => setRequest(null)}
        onExecuted={(next) => {
          setOutcome(next);
          // 진행 기록을 새 실행의 접수 행으로 초기화한다 — 안 지우면 FAILED 후 재실행에서
          // 옛 실행의 줄이 새 패널에 그대로 쌓인다(§4.7이 허용하는 경로다).
          setTransitions([
            { at: next.execution.updated_at, from: null, to: next.execution.status },
          ]);
          // 서버 상태(ACTION_IN_PROGRESS)를 따라오게 한다. 위 locked가 그 사이를 덮는다.
          router.refresh();
        }}
        // 409 PROPOSAL_NOT_EXECUTABLE — 제안이 이미 실행됐거나 무효해졌다. 상세를 다시 읽는다(§4.6).
        onProposalStale={() => router.refresh()}
      />
    </div>
  );
}
