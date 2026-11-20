"""create scans table"""
from alembic import op
import sqlalchemy as sa
revision="20260919_0001"; down_revision=None; branch_labels=None; depends_on=None

def upgrade():
    op.create_table("scans",
        sa.Column("id",sa.String(36),primary_key=True), sa.Column("scanner",sa.String(40),nullable=False),
        sa.Column("target",sa.Text(),nullable=False), sa.Column("normalized_target",sa.Text(),nullable=False),
        sa.Column("risk_score",sa.Integer(),nullable=False), sa.Column("risk_level",sa.String(20),nullable=False),
        sa.Column("confidence",sa.Integer(),nullable=False), sa.Column("summary_uz",sa.Text(),nullable=False),
        sa.Column("evidence",sa.JSON(),nullable=False), sa.Column("recommendations",sa.JSON(),nullable=False),
        sa.Column("limitations",sa.JSON(),nullable=False), sa.Column("duration_ms",sa.Float(),nullable=False),
        sa.Column("created_at",sa.DateTime(timezone=True),nullable=False))
    op.create_index("ix_scans_created_at","scans",["created_at"]); op.create_index("ix_scans_scanner","scans",["scanner"]); op.create_index("ix_scans_risk_score","scans",["risk_score"]); op.create_index("ix_scans_risk_level","scans",["risk_level"])

def downgrade(): op.drop_table("scans")
