"""Link each event to the one before it, so that changes can be found."""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("events", sa.Column("seq", sa.BigInteger(), nullable=True))
    op.add_column("events", sa.Column("prev", sa.String(64), nullable=True))
    op.add_column("events", sa.Column("hash", sa.String(64), nullable=True))
    newest = op.create_table(
        "newest_event",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("seq", sa.BigInteger(), nullable=False),
        sa.Column("hash", sa.String(64), nullable=False),
    )
    op.bulk_insert(newest, [{"id": 1, "seq": 0, "hash": ""}])


def downgrade() -> None:
    op.drop_table("newest_event")
    for column in ("hash", "prev", "seq"):
        op.drop_column("events", column)
