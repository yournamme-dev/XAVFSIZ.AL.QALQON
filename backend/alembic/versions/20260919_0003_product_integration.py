"""product integration tables"""
from alembic import op
import sqlalchemy as sa
revision='20260919_0003';down_revision='20260919_0002';branch_labels=None;depends_on=None
def upgrade():
    op.create_table('user_settings',sa.Column('id',sa.String(36),primary_key=True),sa.Column('user_id',sa.String(36),sa.ForeignKey('users.id',ondelete='CASCADE'),nullable=False),sa.Column('key',sa.String(80),nullable=False),sa.Column('enabled',sa.Boolean(),nullable=False),sa.Column('value',sa.Text(),nullable=False),sa.Column('updated_at',sa.DateTime(timezone=True),nullable=False),sa.UniqueConstraint('user_id','key'));op.create_index('ix_user_settings_user_id','user_settings',['user_id'])
    op.create_table('api_keys',sa.Column('id',sa.String(36),primary_key=True),sa.Column('user_id',sa.String(36),sa.ForeignKey('users.id',ondelete='CASCADE'),nullable=False),sa.Column('name',sa.String(80),nullable=False),sa.Column('prefix',sa.String(16),nullable=False),sa.Column('key_hash',sa.String(64),nullable=False,unique=True),sa.Column('created_at',sa.DateTime(timezone=True),nullable=False));op.create_index('ix_api_keys_user_id','api_keys',['user_id'])
    op.create_table('webhooks',sa.Column('id',sa.String(36),primary_key=True),sa.Column('user_id',sa.String(36),sa.ForeignKey('users.id',ondelete='CASCADE'),nullable=False),sa.Column('url',sa.Text(),nullable=False),sa.Column('event',sa.String(80),nullable=False),sa.Column('enabled',sa.Boolean(),nullable=False),sa.Column('created_at',sa.DateTime(timezone=True),nullable=False));op.create_index('ix_webhooks_user_id','webhooks',['user_id'])
    op.create_table('activity_events',sa.Column('id',sa.String(36),primary_key=True),sa.Column('user_id',sa.String(36),sa.ForeignKey('users.id',ondelete='CASCADE'),nullable=False),sa.Column('action',sa.String(100),nullable=False),sa.Column('detail',sa.Text(),nullable=False),sa.Column('created_at',sa.DateTime(timezone=True),nullable=False));op.create_index('ix_activity_events_user_id','activity_events',['user_id']);op.create_index('ix_activity_events_created_at','activity_events',['created_at'])
def downgrade():
    for t in ['activity_events','webhooks','api_keys','user_settings']:op.drop_table(t)
