"""security platform completion
Revision ID: 20260921_0007
Revises: 20260921_0006
"""
from alembic import op
import sqlalchemy as sa
revision='20260921_0007'; down_revision='20260921_0006'; branch_labels=None; depends_on=None
def upgrade():
    op.add_column('webhooks',sa.Column('secret',sa.String(128),nullable=False,server_default=''))
    op.create_table('user_sessions',sa.Column('id',sa.String(36),primary_key=True),sa.Column('user_id',sa.String(36),sa.ForeignKey('users.id',ondelete='CASCADE'),nullable=False),sa.Column('token_hash',sa.String(64),nullable=False,unique=True),sa.Column('user_agent',sa.String(500),nullable=False,server_default=''),sa.Column('ip_hint',sa.String(80),nullable=False,server_default=''),sa.Column('last_seen_at',sa.DateTime(timezone=True),nullable=False),sa.Column('revoked_at',sa.DateTime(timezone=True)),sa.Column('created_at',sa.DateTime(timezone=True),nullable=False))
    op.create_index('ix_user_sessions_user_id','user_sessions',['user_id']); op.create_index('ix_user_sessions_token_hash','user_sessions',['token_hash'])
    op.create_table('two_factor_secrets',sa.Column('user_id',sa.String(36),sa.ForeignKey('users.id',ondelete='CASCADE'),primary_key=True),sa.Column('secret',sa.String(128),nullable=False),sa.Column('enabled',sa.Boolean(),nullable=False,server_default=sa.false()),sa.Column('recovery_hashes',sa.Text(),nullable=False,server_default='[]'),sa.Column('created_at',sa.DateTime(timezone=True),nullable=False))
    op.create_table('team_audit_events',sa.Column('id',sa.String(36),primary_key=True),sa.Column('team_id',sa.String(36),sa.ForeignKey('teams.id',ondelete='CASCADE'),nullable=False),sa.Column('actor_user_id',sa.String(36),sa.ForeignKey('users.id',ondelete='CASCADE'),nullable=False),sa.Column('action',sa.String(100),nullable=False),sa.Column('detail',sa.Text(),nullable=False,server_default=''),sa.Column('created_at',sa.DateTime(timezone=True),nullable=False)); op.create_index('ix_team_audit_events_team_id','team_audit_events',['team_id'])
    op.create_table('webhook_deliveries',sa.Column('id',sa.String(36),primary_key=True),sa.Column('webhook_id',sa.String(36),sa.ForeignKey('webhooks.id',ondelete='CASCADE'),nullable=False),sa.Column('event',sa.String(80),nullable=False),sa.Column('status',sa.String(30),nullable=False),sa.Column('attempts',sa.Integer(),nullable=False),sa.Column('response_code',sa.Integer()),sa.Column('last_error',sa.Text(),nullable=False,server_default=''),sa.Column('created_at',sa.DateTime(timezone=True),nullable=False)); op.create_index('ix_webhook_deliveries_webhook_id','webhook_deliveries',['webhook_id'])
def downgrade():
    op.drop_table('webhook_deliveries');op.drop_table('team_audit_events');op.drop_table('two_factor_secrets');op.drop_table('user_sessions');op.drop_column('webhooks','secret')
