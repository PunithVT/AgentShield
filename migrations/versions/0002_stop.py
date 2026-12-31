"""Create the table for the kill switch."""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    stop = op.create_table(
        "stop",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("stopped", sa.Boolean(), nullable=False),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.bulk_insert(stop, [{"id": 1, "stopped": False, "changed_at": None}])


def downgrade() -> None:
    op.drop_table("stop")
