"""incidents.agent_no_action_reason — 서버가 확정한 SecOps 조치 없음 이유

빈 메뉴의 SecOps 분석은 이제 진단을 마치고 NO_PROPOSAL로 닫힌다(진단이 실패하면 FAILED). 조치 없음 이유를
실패 사유와 따로 남겨 조회 응답이 둘을 함께 싣는다. 실패 사유와 같은 이유로 PG enum이 아니라 문자열이다.
기존 행은 NULL이고 지어낸 값을 채우지 않는다 — 진단 도입 전 기록은 실패 사유(agent_failure_reason)로
그대로 읽힌다. 이유는 NO_PROPOSAL·FAILED 호출에만 둔다(CHECK).

Revision ID: c3e8d5a1f702
Revises: b671a1c2d301
Create Date: 2026-11-21 10:00:00.000000
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "c3e8d5a1f702"
down_revision = "b671a1c2d301"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("incidents", sa.Column("agent_no_action_reason", sa.String(64), nullable=True))
    op.create_check_constraint(
        "no_action_reason_when_closed", "incidents",
        "agent_no_action_reason IS NULL OR agent_invocation_status IN ('NO_PROPOSAL', 'FAILED')",
    )


def downgrade() -> None:
    op.drop_constraint("no_action_reason_when_closed", "incidents", type_="check")
    op.drop_column("incidents", "agent_no_action_reason")
