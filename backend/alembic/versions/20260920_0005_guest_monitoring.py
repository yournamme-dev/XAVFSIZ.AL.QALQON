"""guest monitoring scope

Revision ID: 20260920_0005
Revises: 20260920_0004
"""
from alembic import op
import sqlalchemy as sa
revision='20260920_0005'
down_revision='20260920_0004'
branch_labels=None
depends_on=None

def upgrade():
    op.add_column('monitoring_targets',sa.Column('guest_session_id',sa.String(length=128),nullable=True))
    op.create_index('ix_monitoring_targets_guest_session_id','monitoring_targets',['guest_session_id'],unique=False)

def downgrade():
    op.drop_index('ix_monitoring_targets_guest_session_id',table_name='monitoring_targets')
    op.drop_column('monitoring_targets','guest_session_id')
