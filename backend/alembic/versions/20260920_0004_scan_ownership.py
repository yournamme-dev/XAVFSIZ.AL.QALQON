"""scope scans to authenticated users or browser guest sessions"""
from alembic import op
import sqlalchemy as sa
revision='20260920_0004'; down_revision='20260919_0003'; branch_labels=None; depends_on=None

def upgrade():
    op.add_column('scans', sa.Column('user_id', sa.String(36), nullable=True))
    op.add_column('scans', sa.Column('guest_session_id', sa.String(64), nullable=True))
    op.create_foreign_key('fk_scans_user_id_users','scans','users',['user_id'],['id'],ondelete='CASCADE')
    op.create_index('ix_scans_user_id','scans',['user_id'])
    op.create_index('ix_scans_guest_session_id','scans',['guest_session_id'])

def downgrade():
    op.drop_index('ix_scans_guest_session_id',table_name='scans'); op.drop_index('ix_scans_user_id',table_name='scans')
    op.drop_constraint('fk_scans_user_id_users','scans',type_='foreignkey')
    op.drop_column('scans','guest_session_id'); op.drop_column('scans','user_id')
