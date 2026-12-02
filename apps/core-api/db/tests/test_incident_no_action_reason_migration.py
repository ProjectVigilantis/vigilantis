"""incidents.agent_no_action_reason 마이그레이션 — 실제 PostgreSQL/Alembic.

단일 head 위에 붙는다. 기존 인시던트는 남고 새 칸은 NULL이다 — 진단 도입 전 조치 없음 기록은 실패 사유
칸에 그대로 남고, 지어낸 이유를 채우지 않는다. 이유는 NO_PROPOSAL·FAILED 호출에만 둘 수 있다.
왕복 뒤 ORM 과 같다.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from config import get_settings
from db import models
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError

REVISION = "c3e8d5a1f702"
PARENT = "b671a1c2d301"
CONFIG_PATH = Path(__file__).resolve().parents[2] / "alembic.ini"


def test_revision_follows_the_previous_head_and_leads_to_the_single_head():
    script = ScriptDirectory.from_config(Config(str(CONFIG_PATH)))
    assert script.get_revision(REVISION).down_revision == PARENT
    [head] = script.get_heads()
    assert REVISION in {rev.revision for rev in script.walk_revisions(base="base", head=head)}


def test_historical_no_action_row_survives_with_null_reason(pg_engine, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", pg_engine.url.render_as_string(hide_password=False))
    get_settings.cache_clear()
    config = Config(str(CONFIG_PATH))
    incident_id = str(uuid.uuid4())
    command.downgrade(config, PARENT)
    try:
        assert "agent_no_action_reason" not in {
            c["name"] for c in inspect(pg_engine).get_columns("incidents")}
        # 진단 도입 전의 조치 없음 기록 — 실패 사유 칸에만 남아 있다
        with pg_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO incidents (incident_id, subject_arn, category, status, title, "
                    "initial_risk_level, initial_risk_reason_codes, summary_lines, "
                    "agent_invocation_status, agent_failure_reason, created_at, updated_at) "
                    "VALUES (:incident, 'arn:aws:ec2:ap-northeast-2:123456789012:security-group/sg-1', "
                    "CAST('SECOPS' AS incident_category), CAST('FAILED' AS incident_status), 'OPEN_IP', "
                    "CAST('MEDIUM' AS risk_level), '[\"RISK_OPEN_INGRESS_WORLD\"]'::jsonb, '[]'::jsonb, "
                    "CAST('FAILED' AS agent_invocation_status), 'NO_ACTION_AVAILABLE', now(), now())"
                ),
                {"incident": incident_id},
            )
    finally:
        command.upgrade(config, "head")
        get_settings.cache_clear()
    try:
        with pg_engine.connect() as conn:
            stored = conn.execute(
                select(models.Incident.agent_failure_reason, models.Incident.agent_no_action_reason)
                .where(models.Incident.incident_id == incident_id)
            ).one()
            assert tuple(stored) == ("NO_ACTION_AVAILABLE", None)
            assert compare_metadata(MigrationContext.configure(conn), models.Base.metadata) == []
        with pg_engine.begin() as conn:
            conn.execute(
                text("UPDATE incidents SET agent_no_action_reason = 'NACL_TARGET_UNAVAILABLE', "
                     "agent_failure_reason = NULL, "
                     "agent_invocation_status = 'NO_PROPOSAL' WHERE incident_id = :i"),
                {"i": incident_id},
            )
        # 진단이 끝나지 않은 호출(선점 중·성공)에 이유가 남으면 조회가 다른 분석에 이유를 붙인다
        for status in ("IN_PROGRESS", "SUCCEEDED", "PENDING"):
            with pytest.raises(IntegrityError, match="no_action_reason_when_closed"), pg_engine.begin() as conn:
                conn.execute(
                    text("UPDATE incidents SET agent_invocation_status = CAST(:s AS agent_invocation_status) "
                         "WHERE incident_id = :i"),
                    {"i": incident_id, "s": status},
                )
    finally:
        with pg_engine.begin() as conn:
            conn.execute(text("DELETE FROM incidents WHERE incident_id = :i"), {"i": incident_id})
