"""Add dry_run to blocked_rules.

Revision ID: a9c3e7f1b2d4
Revises: 8i9j0k1l2m3n4o5p6q
Create Date: 2026-12-15 09:00:00.000000
"""
from alembic import op
import sqlalchemy as sa

revision = 'a9c3e7f1b2d4'
down_revision = '8i9j0k1l2m3n4o5p6q'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('blocked_rules') as batch_op:
        batch_op.add_column(
            sa.Column('dry_run', sa.Boolean(), nullable=False, server_default=sa.false())
        )


def downgrade() -> None:
    with op.batch_alter_table('blocked_rules') as batch_op:
        batch_op.drop_column('dry_run')
