"""indexes: review_runs.started_at / finished_at (rate limit, budget), findings.github_comment_id

Revision ID: c3a7e19d5b62
Revises: b1d5e83f4c70
Create Date: 2026-12-07 12:00:00.000000

"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "c3a7e19d5b62"
down_revision: str | Sequence[str] | None = "b1d5e83f4c70"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_index(op.f("ix_review_runs_started_at"), "review_runs", ["started_at"])
    op.create_index(op.f("ix_review_runs_finished_at"), "review_runs", ["finished_at"])
    op.create_index(op.f("ix_findings_github_comment_id"), "findings", ["github_comment_id"])


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(op.f("ix_findings_github_comment_id"), table_name="findings")
    op.drop_index(op.f("ix_review_runs_finished_at"), table_name="review_runs")
    op.drop_index(op.f("ix_review_runs_started_at"), table_name="review_runs")
