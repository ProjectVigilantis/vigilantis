'use client';

// 침해사고 신고 초안(#623 · PR #631 · #640 C1). 만들기는 POST(모델 호출), 보관본은 GET이다.
// 권한은 근거 내려받기와 같은 `EXECUTE_ACTION`이다(서버 `require_export_evidence`).

import { useState } from 'react';

import { useEvidenceExportBlockedReason } from '@/components/auth/session-provider';
import { Button } from '@/components/ui/button';
import {
  ApiError,
  downloadReportDraft,
  generateReportDraft,
  reportDraftFilename,
  type EvidenceExportFormat,
} from '@/lib/api/client';

type Pending = 'generate' | EvidenceExportFormat | null;

function saveFile(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  // 클릭 처리 뒤에 해제한다. 같은 틱에 해제하면 일부 브라우저가 내려받기를 시작하지 못한다.
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

export function ReportDraft({ incidentId }: { incidentId: string }) {
  const blocked = useEvidenceExportBlockedReason();
  const [pending, setPending] = useState<Pending>(null);
  const [error, setError] = useState('');

  async function run(kind: Exclude<Pending, null>) {
    setPending(kind);
    setError('');
    const format: EvidenceExportFormat = kind === 'generate' ? 'md' : kind;
    try {
      const blob =
        kind === 'generate'
          ? await generateReportDraft(incidentId, format)
          : await downloadReportDraft(incidentId, format);
      saveFile(blob, reportDraftFilename(incidentId, format));
    } catch (caught) {
      setError(caught instanceof ApiError || caught instanceof Error ? caught.message : '요청을 보내지 못했습니다.');
    } finally {
      setPending(null);
    }
  }

  const disabled = blocked !== null || pending !== null;
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" variant="outline" size="sm" disabled={disabled} onClick={() => run('generate')}>
          {pending === 'generate' ? '초안 만드는 중…' : '초안 만들기'}
        </Button>
        <Button type="button" variant="outline" size="sm" disabled={disabled} onClick={() => run('md')}>
          {pending === 'md' ? '받는 중…' : '보관본 Markdown'}
        </Button>
        <Button type="button" variant="outline" size="sm" disabled={disabled} onClick={() => run('json')}>
          {pending === 'json' ? '받는 중…' : '보관본 JSON'}
        </Button>
        {blocked !== null ? <span className="text-muted-foreground text-xs">{blocked}</span> : null}
      </div>
      <p className="text-muted-foreground text-xs">
        AI가 쓴 초안입니다. 기관에 내기 전에 사람이 내용을 확인해야 합니다. 보관본은 마지막으로 만든 판이며 7일 뒤 지워집니다.
      </p>
      {error ? (
        <p role="alert" className="text-destructive text-sm">
          {error}
        </p>
      ) : null}
    </div>
  );
}
