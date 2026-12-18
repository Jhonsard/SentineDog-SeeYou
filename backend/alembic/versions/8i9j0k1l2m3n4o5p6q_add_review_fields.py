"""Add review_status, reviewed_by, reviewed_at to blocked_rules.

Revision ID: 8i9j0k1l2m3n4o5p6q
Revises: h8i9j0k1l2m3_add_audit_logs
Create Date: 2026-12-14 14:00:00.000000
"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '8i9j0k1l2m3n4o5p6q'
down_revision = 'h8i9j0k1l2m3_add_audit_logs'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('blocked_rules') as batch_op:
        batch_op.add_column(sa.Column('review_status', sa.String(20), nullable=True))
        batch_op.add_column(sa.Column('reviewed_by', sa.String(100), nullable=True))
        batch_op.add_column(sa.Column('reviewed_at', sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('blocked_rules') as batch_op:
        batch_op.drop_column('reviewed_at')
        batch_op.drop_column('reviewed_by')
        batch_op.drop_column('review_status')
