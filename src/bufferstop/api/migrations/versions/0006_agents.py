"""Store which agent made a call."""

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for table in ("events", "approvals", "drills"):
        op.add_column(table, sa.Column("agent", sa.String(40), nullable=True))
    op.create_index("ix_events_agent_id", "events", ["agent", "id"])


def downgrade() -> None:
    op.drop_index("ix_events_agent_id", "events")
    for table in ("drills", "approvals", "events"):
        op.drop_column(table, "agent")
