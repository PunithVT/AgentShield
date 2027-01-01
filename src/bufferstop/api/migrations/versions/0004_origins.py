"""Store where the values in a request came from."""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("approvals", sa.Column("origins", sa.JSON(none_as_null=True), nullable=True))
    op.add_column("drills", sa.Column("origins", sa.JSON(none_as_null=True), nullable=True))


def downgrade() -> None:
    op.drop_column("drills", "origins")
    op.drop_column("approvals", "origins")
