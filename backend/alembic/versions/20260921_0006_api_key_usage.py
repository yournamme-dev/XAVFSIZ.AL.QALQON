"""api key usage and revocation

Revision ID: 20260921_0006
Revises: 20260920_0005
"""
from alembic import op
import sqlalchemy as sa
revision="20260921_0006"
down_revision="20260920_0005"
branch_labels=None
depends_on=None
def upgrade():
    op.add_column("api_keys", sa.Column("usage_count", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("api_keys", sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("api_keys", sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True))
def downgrade():
    op.drop_column("api_keys","revoked_at"); op.drop_column("api_keys","last_used_at"); op.drop_column("api_keys","usage_count")
