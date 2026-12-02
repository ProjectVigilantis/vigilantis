import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire, registerHooks } from 'node:module';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';

import type {
  AnalysisFailureReason,
  AnalysisResult,
  GuardDutyActivity,
  IncidentResponse,
  IsolationRecommendationBasis,
  IsolationRecommendationReason,
  RecommendationItem,
} from '../types/api.ts';

const sourceRoot = new URL('../', import.meta.url);
const require = createRequire(import.meta.url);
const nextEntries = new Map(['next/link', 'next/navigation'].map((specifier) => [
  specifier, pathToFileURL(require.resolve(specifier)).href,
]));
const compilerOptions: ts.CompilerOptions = {
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  jsx: ts.JsxEmit.ReactJSX,
  paths: { '@/*': [fileURLToPath(sourceRoot) + '*'] },
};

const activity: GuardDutyActivity = {
  resource_role: { status: 'RECORDED', value: 'ACTOR' },
  action_type: { status: 'RECORDED', value: 'NETWORK_CONNECTION' },
  connection_direction: { status: 'RECORDED', value: 'OUTBOUND' },
  remote_ip: { status: 'RECORDED', value: '203.0.113.42' },
  blocked: { status: 'RECORDED', value: false },
};
const basis: IsolationRecommendationBasis = {
  origin: 'SERVER_RULE',
  rule_id: 'PROTECTED_EC2_ISOLATION',
  rule_version: 1,
  classification: 'CONDITIONALLY_RECOMMENDED',
  reason_code: 'GUARDDUTY_SSH_BRUTE_FORCE_ACTOR',
  evaluated_at: '2026-11-13T01:02:03.123456Z',
};
const candidate: RecommendationItem = {
  runbook_id: 'RUNBOOK_EC2_ISOLATE',
  target_arn: 'arn:aws:ec2:ap-northeast-2:123456789012:instance/i-candidate',
  display_parameters: {},
  ai_savings_estimate: null,
  evidence_ids: ['candidate-evidence'],
  recommendation_basis: basis,
  recommendation_evidence: {
    evidence_id: 'candidate-evidence',
    target_arn: 'arn:aws:ec2:ap-northeast-2:123456789012:instance/i-candidate',
    finding_id: 'stored-finding',
    finding_type: 'UnauthorizedAccess:EC2/SSHBruteForce',
    resource_type: 'Instance',
    first_seen_at: '2026-11-12T01:00:00Z',
    last_seen_at: '2026-11-12T02:00:00Z',
    activity,
  },
};

test('stored candidate judgement presentation', async (t) => {
  const hooks = registerHooks({
    resolve(specifier, context, nextResolve) {
      if (nextEntries.has(specifier) && context.parentURL?.startsWith(sourceRoot.href)) {
        return nextResolve(nextEntries.get(specifier)!, context);
      }
      if (specifier.startsWith('@/') || (specifier.startsWith('.') && context.parentURL?.startsWith(sourceRoot.href))) {
        const resolved = ts.resolveModuleName(specifier, fileURLToPath(context.parentURL!), compilerOptions, ts.sys).resolvedModule;
        if (resolved !== undefined) return nextResolve(pathToFileURL(resolved.resolvedFileName).href, context);
      }
      return nextResolve(specifier, context);
    },
    load(url, context, nextLoad) {
      if (url.startsWith(sourceRoot.href) && url.endsWith('.tsx')) {
        return {
          format: 'module',
          source: ts.transpileModule(readFileSync(fileURLToPath(url), 'utf8'), { compilerOptions }).outputText,
          shortCircuit: true,
        };
      }
      return nextLoad(url, context);
    },
  });
  try {
    const { CandidateRecommendation } = await import('../components/incidents/candidate-recommendation.tsx');
    const render = (recommendation: RecommendationItem = candidate) =>
      renderToStaticMarkup(createElement(CandidateRecommendation, { recommendation }));
    const withActivity = (next: GuardDutyActivity | null): RecommendationItem => ({
      ...candidate,
      recommendation_evidence: { ...candidate.recommendation_evidence!, activity: next },
    });

    await t.test('conditional proposal keeps its human condition beside its stored rule and evidence', () => {
      const html = render();
      assert.match(html, /조건부 추천/);
      assert.match(html, /승인 전 확인:[\s\S]*정당한 업무 또는 승인된 테스트 사유가 없는지/);
      assert.match(html, /조건부 격리 제안[\s\S]*침해 사실이나 즉시 격리 필요성을 증명하지 않습니다/);
      assert.match(html, /가드레일 통과는 제안을 허용하는 조건일 뿐/);
      assert.match(html, /SERVER_RULE/);
      assert.match(html, /PROTECTED_EC2_ISOLATION · v1/);
      assert.match(html, /href="#candidate-evidence-RUNBOOK_EC2_ISOLATE-candidate-evidence"/);
      assert.match(html, /id="candidate-evidence-RUNBOOK_EC2_ISOLATE-candidate-evidence"/);
      for (const fact of ['stored-finding', 'UnauthorizedAccess:EC2/SSHBruteForce', 'Instance',
        'i-candidate', 'ACTOR', 'NETWORK_CONNECTION', 'OUTBOUND', '203.0.113.42']) {
        assert.ok(html.includes(fact), `stored fact visible: ${fact}`);
      }
      assert.match(html, /기록된 대상 주소/);
      assert.match(html, /차단 기록 \(Blocked\)[\s\S]*false · 기록됨/);
      assert.match(html, /false이며 성공·안전을 뜻하지 않습니다/);
    });

    await t.test('candidate timestamps display KST while preserving source instants', () => {
      const times = [...render().matchAll(
        /<dt[^>]*>([^<]+)<\/dt><dd[^>]*><time datetime="([^"]+)">([^<]+)<\/time><\/dd>/gi,
      )].map(([, label, dateTime, text]) => ({ label, dateTime, text }));
      assert.deepEqual(times.map(({ label, dateTime }) => ({ label, dateTime })), [
        {
          label: '판단 시각', dateTime: '2026-11-13T01:02:03.123456Z',
        },
        {
          label: '최초 관측', dateTime: '2026-11-12T01:00:00Z',
        },
        {
          label: '최근 관측', dateTime: '2026-11-12T02:00:00Z',
        },
      ]);
      const expectedText = [
        /^2026\. 11\. 13\. (?:오전|AM) 10:02:03 KST$/,
        /^2026\. 11\. 12\. (?:오전|AM) 10:00:00 KST$/,
        /^2026\. 11\. 12\. (?:오전|AM) 11:00:00 KST$/,
      ];
      for (const [index, { text }] of times.entries()) {
        assert.match(text, expectedText[index]);
      }
    });

    await t.test('manual rows show their stored reason even when snapshot facts look positive', () => {
      const reasons: [IsolationRecommendationReason, RegExp][] = [
        ['TARGET_ADDRESS_NOT_PROVIDED', /유효한 대상 주소가 제공되지/],
        ['RESOURCE_ROLE_TARGET', /이 자원은 TARGET/],
        ['RESOURCE_ROLE_UNKNOWN', /자원 역할을 인식할 수 없/],
        ['RESOURCE_ROLE_NOT_CAPTURED', /자원 역할을 확인할 수 없/],
        ['FINDING_TYPE_NOT_COVERED', /탐지 유형은[\s\S]*규칙의 대상이 아닙니다/],
        ['DIRECTION_NOT_CONFIRMED', /OUTBOUND 방향을 확인할 수 없/],
        ['DIRECTION_CONFLICT', /자원 역할과 연결 방향이[\s\S]*조건에 맞지 않/],
        ['EVIDENCE_TARGET_MISMATCH', /증거의 대상과[\s\S]*후보의 대상이 일치하지/],
      ];
      for (const [reason_code, reason] of reasons) {
        const html = render({
          ...candidate,
          recommendation_basis: { ...basis, classification: 'OPERATOR_JUDGEMENT_REQUIRED', reason_code },
        });
        assert.match(html, /관제자 판단 필요/);
        assert.match(html, reason);
        assert.match(html, /격리를 추천한다는 뜻이 아닙니다/);
        assert.ok(html.includes(reason_code));
        assert.doesNotMatch(html, /승인 전 확인:/);
      }
    });

    await t.test('legacy missing judgement is not reconstructed from a positive snapshot', () => {
      for (const recommendation_basis of [null, undefined]) {
        const html = render({ ...candidate, recommendation_basis });
        assert.match(html, /저장된 후보 판단 없음/);
        assert.match(html, /탐지 사실이나 인시던트 요약으로 추천 여부를 추정하지 않습니다/);
        assert.doesNotMatch(html, /조건부 추천|관제자 판단 필요|SERVER_RULE/);
        assert.match(html, /stored-finding/);
      }
      const html = render({
        runbook_id: 'RUNBOOK_EC2_ISOLATE', target_arn: candidate.target_arn,
        display_parameters: {}, ai_savings_estimate: null,
      });
      assert.match(html, /저장된 근거 ID 없음/);
      assert.match(html, /저장된 탐지 스냅샷 없음/);
    });

    await t.test('uncollected, absent, invalid and unrecognized facts remain distinguishable', () => {
      assert.match(render(withActivity(null)), /활동 사실[\s\S]*미수집/);
      const html = render(withActivity({
        ...activity,
        resource_role: { status: 'ABSENT' },
        action_type: { status: 'UNRECOGNIZED', source_value: '<NEW_ACTION>' },
        connection_direction: { status: 'RECORDED', value: 'UNKNOWN' },
        remote_ip: { status: 'INVALID' },
      }));
      assert.match(html, /자원 역할[\s\S]*원천 누락/);
      assert.match(html, /인식 불가[\s\S]*&lt;NEW_ACTION&gt;/);
      assert.match(html, /연결 방향[\s\S]*UNKNOWN · 기록됨/);
      assert.match(html, /원격 IP \(원문 필드\)[\s\S]*유효하지 않은 원천 값/);
      assert.match(html, /차단 기록 \(Blocked\)[\s\S]*false · 기록됨/);
      assert.doesNotMatch(html, /<NEW_ACTION>/);
    });

    await t.test('remote address semantics require the recorded role, action and direction together', () => {
      assert.match(render(withActivity({
        ...activity, resource_role: { status: 'RECORDED', value: 'TARGET' },
        connection_direction: { status: 'RECORDED', value: 'INBOUND' },
      })), /기록된 상대 주소/);
      for (const next of [
        { ...activity, resource_role: { status: 'ABSENT' } },
        { ...activity, action_type: { status: 'RECORDED', value: 'PORT_PROBE' } },
        { ...activity, connection_direction: { status: 'RECORDED', value: 'INBOUND' } },
        { ...activity, connection_direction: { status: 'RECORDED', value: 'UNKNOWN' } },
      ] satisfies GuardDutyActivity[]) {
        const html = render(withActivity(next));
        assert.match(html, /원격 IP \(원문 필드\)/);
        assert.doesNotMatch(html, /<dt[^>]*>기록된 (대상|상대) 주소/);
      }
    });

    await t.test('incident detail separates diagnosis, server outcomes and candidate judgement', async (t) => {
      const { IncidentDetail } = await import('../components/incidents/incident-detail.tsx');
      const { AppRouterContext } = require('next/dist/shared/lib/app-router-context.shared-runtime');
      const incident: IncidentResponse = {
        incident_id: 'stored-candidate',
        title: '서버 격리 제안',
        subject_arn: 'arn:aws:ec2:ap-northeast-2:123456789012:instance/i-incident',
        category: 'SECOPS', status: 'AWAITING_APPROVAL',
        initial_risk_level: 'MEDIUM', reviewed_risk_level: null,
        response_mode: 'AGENT_WAIT', threat_context: null,
        analysis_result: { status: 'NO_ACTION_AVAILABLE', failure_reason: 'NO_ACTION_AVAILABLE', guardrail_rejections: [] },
        summary_lines: ['INCIDENT_MODEL_SUMMARY', 'INCIDENT_SECOND_LINE', 'INCIDENT_THIRD_LINE'],
        evidence_ids: ['incident-wide-evidence'],
        recommendations: [candidate], executions: [],
        resolution: null, resolution_note: null, resolved_at: null,
        auto_isolation_block: 'WAIT_NOT_STARTED',
        created_at: '2026-11-13T00:00:00Z', updated_at: '2026-11-13T00:00:00Z',
      };
      const router = {
        back() {}, forward() {}, refresh() {}, push() {}, replace() {}, prefetch() {},
        bfcacheId: 'stored-candidate',
      };
      const renderIncident = (over: Partial<IncidentResponse> = {}) =>
        renderToStaticMarkup(createElement(AppRouterContext.Provider, { value: router },
        createElement(IncidentDetail, {
          incident: { ...incident, ...over }, audit: { kind: 'ready', items: [], truncated: false }, assets: [],
        })));
      const html = renderIncident();
      assert.match(html, /인시던트 분석 요약[\s\S]*후보별 서버 규칙 판단과는 별개[\s\S]*INCIDENT_MODEL_SUMMARY/);
      const proposals = html.slice(html.indexOf('제안 조치'));
      assert.match(proposals, /조건부 추천[\s\S]*stored-finding/);
      assert.doesNotMatch(proposals, /INCIDENT_MODEL_SUMMARY|incident-wide-evidence|i-incident/);

      const summaryLines = [
        '관측: 저장된 탐지에서 외부 주소와의 연결 시도가 확인됐습니다.',
        '판단: 현재 근거만으로 침해 성공 여부를 확정할 수 없습니다.',
        '확인: 해당 연결이 승인된 업무 또는 테스트인지 관제자가 확인해야 합니다.',
      ];
      const renderDiagnosis = (analysis_result: AnalysisResult | null, status: IncidentResponse['status'] = 'AWAITING_CLOSURE') =>
        renderIncident({ status, analysis_result, recommendations: [], summary_lines: summaryLines });
      const assertSummary = (output: string) => {
        const summary = output.slice(output.indexOf('인시던트 분석 요약'), output.indexOf('근거 데이터'));
        assert.equal([...summary.matchAll(/<li\b/g)].length, 3);
        for (const line of summaryLines) assert.ok(summary.includes(line));
        assert.match(output, /제안 조치[\s\S]*실행할 제안이 없습니다/);
        assert.doesNotMatch(output, /조건부 추천|stored-finding/);
      };

      await t.test('valid diagnosis without recommendations shows each server no-action reason and all three summary lines', () => {
        const reasons = [
          ['NO_ACTION_AVAILABLE', /이 위협·자산에 제공할 자동 조치가 없습니다/],
          ['SOURCE_ADDRESS_UNSUPPORTED', /IPv6 출발지는 NACL 차단을 지원하지 않습니다/],
          ['NACL_TARGET_UNAVAILABLE', /NACL 차단에 필요한 대상을 확인할 수 없습니다/],
        ] as const;
        for (const [no_action_reason, notice] of reasons) {
          const output = renderDiagnosis({
            status: 'NO_PROPOSAL', failure_reason: null, no_action_reason, guardrail_rejections: [],
          });
          assert.match(output, /AI 조치 제안 없음/);
          assert.match(output, /자동 조치 없음 사유/);
          assert.match(output, notice);
          assert.ok(output.includes(no_action_reason));
          assert.match(output, /조치가 불필요하거나 위협이 해소됐다는 뜻은 아닙니다/);
          assert.doesNotMatch(output, /분석 실패|실패 사유/);
          assertSummary(output);
        }
      });

      await t.test('a failed diagnosis keeps its failure and the independent server no-action cause visible together', () => {
        const output = renderDiagnosis({
          status: 'FAILED', failure_reason: 'MODEL_UNAVAILABLE',
          no_action_reason: 'NACL_TARGET_UNAVAILABLE', guardrail_rejections: [],
        }, 'FAILED');
        assert.match(output, /분석 실패/);
        assert.match(output, /실패 사유[\s\S]*모델 서비스의 시간 초과·일시 오류/);
        assert.match(output, /자동 조치 없음 사유[\s\S]*NACL 차단에 필요한 대상/);
        assert.ok(output.includes('MODEL_UNAVAILABLE'));
        assert.ok(output.includes('NACL_TARGET_UNAVAILABLE'));
        assertSummary(output);
      });

      await t.test('insufficient evidence, actual refusal, ambiguous historical rejection and contract failures stay distinct', () => {
        const failures: [AnalysisFailureReason, RegExp][] = [
          ['INSUFFICIENT_EVIDENCE', /진단에 필요한 근거가 부족합니다/],
          ['MODEL_REFUSAL', /모델이 진단 응답 생성을 거부했습니다/],
          ['MODEL_REJECTED', /인증·요청 오류 또는 이전 기록의 모델 응답 거부일 수 있어 원인을 구분할 수 없습니다/],
          ['MODEL_CONTRACT_VIOLATION', /모델 요청·응답 형식을 처리하지 못했습니다/],
          ['OUTPUT_CONTRACT_VIOLATION', /진단 결과가 서버 검증을 통과하지 못했습니다/],
        ];
        for (const [failure_reason, notice] of failures) {
          const output = renderDiagnosis({
            status: 'FAILED', failure_reason, no_action_reason: null, guardrail_rejections: [],
          }, 'FAILED');
          assert.match(output, notice);
          assert.ok(output.includes(failure_reason));
          assert.doesNotMatch(output, /자동 조치 없음 사유/);
          if (failure_reason !== 'MODEL_REFUSAL') {
            assert.doesNotMatch(output, /모델이 진단 응답 생성을 거부했습니다/);
          }
          if (failure_reason !== 'INSUFFICIENT_EVIDENCE') {
            assert.doesNotMatch(output, /진단에 필요한 근거가 부족합니다/);
          }
          assertSummary(output);
        }
      });

      await t.test('legacy no-action and missing optional fields do not fabricate a new reason or diagnosis', () => {
        for (const noAction of [{}, { no_action_reason: null }]) {
          const output = renderDiagnosis({
            status: 'NO_PROPOSAL', failure_reason: null, guardrail_rejections: [], ...noAction,
          });
          assert.match(output, /AI 조치 제안 없음/);
          assert.doesNotMatch(output, /자동 조치 없음 사유|IPv6 출발지|NACL 차단/);
          assertSummary(output);
        }
        const legacy = renderDiagnosis({
          status: 'NO_ACTION_AVAILABLE', failure_reason: 'SOURCE_ADDRESS_UNSUPPORTED', guardrail_rejections: [],
        }, 'FAILED');
        assert.match(legacy, /AI가 제공할 조치 없음 \(이전 기록\)/);
        assert.match(legacy, /IPv6 출발지는 NACL 차단을 지원하지 않습니다/);
        assert.doesNotMatch(legacy, /분석 실패|실패 사유|자동 조치 없음 사유/);
        assertSummary(legacy);
        const unavailable = renderIncident({
          status: 'AWAITING_CLOSURE', recommendations: [], summary_lines: [],
          analysis_result: { status: 'UNAVAILABLE', failure_reason: null, guardrail_rejections: [] },
        });
        assert.match(unavailable, /저장된 평가 기록만으로 분석 결과를 확인할 수 없음/);
        assert.match(unavailable, /저장된 판단 근거가 없습니다/);
        assert.doesNotMatch(unavailable, /모델이 진단 응답 생성을 거부했습니다|자동 조치 없음 사유/);
        assertSummary(renderDiagnosis(null));
      });

      await t.test('unknown and unrecorded failures remain readable without claiming refusal or no action', () => {
        for (const failure_reason of ['FUTURE_FAILURE' as AnalysisFailureReason, null]) {
          const output = renderDiagnosis({
            status: 'FAILED', failure_reason, guardrail_rejections: [],
          }, 'FAILED');
          if (failure_reason === null) {
            assert.match(output, /분석 실패 사유가 저장되어 있지 않습니다/);
          } else {
            assert.match(output, /알 수 없는 분석 실패 사유/);
            assert.ok(output.includes(failure_reason));
          }
          assert.doesNotMatch(output, /모델이 진단 응답 생성을 거부했습니다|자동 조치 없음 사유/);
          assertSummary(output);
        }
      });
    });
  } finally {
    hooks.deregister();
  }
});
